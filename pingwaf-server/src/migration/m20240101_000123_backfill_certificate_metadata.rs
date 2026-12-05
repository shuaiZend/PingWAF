//! Rebuilds the inventory metadata for existing PEM uploads.

use sea_orm::{
    ColumnTrait, Condition, EntityTrait, QueryFilter, QueryOrder, QuerySelect,
};
use sea_orm_migration::prelude::*;
use uuid::Uuid;

use crate::api::error::ApiError;
use crate::api::validation::validate_pem_bundle;
use crate::models::site_certificates::{ActiveModel, Column, Entity};
use crate::pki::mtls::CertMeta;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        backfill_uploaded_certificates(manager, |meta| {
            let mut fields = ActiveModel::default();
            fields.set_pem_metadata(meta);
            Ok(fields)
        })
        .await
    }

    async fn down(&self, _manager: &SchemaManager) -> Result<(), DbErr> {
        // The corrected values are valid under the previous schema as well.
        Ok(())
    }
}

pub(super) async fn backfill_uploaded_certificates(
    manager: &SchemaManager<'_>,
    prepare: impl Fn(CertMeta) -> Result<ActiveModel, ApiError> + Send + Sync,
) -> Result<(), DbErr> {
    let db = manager.get_connection();
    let mut after = None;
    loop {
        let mut query = Entity::find()
            .select_only()
            .columns([Column::Id, Column::CertPem])
            .filter(Column::CertPem.is_not_null())
            .filter(
                Condition::any()
                    .add(Column::AutoRenew.eq(false))
                    .add(Column::AcmeEmail.is_null())
                    .add(Expr::cust("btrim(acme_email) = ''")),
            )
            .order_by_asc(Column::Id)
            .limit(100);
        if let Some(id) = after {
            query = query.filter(Column::Id.gt(id));
        }
        let rows = query.into_tuple::<(Uuid, String)>().all(db).await?;
        if rows.is_empty() {
            break;
        }
        for (id, pem) in rows {
            after = Some(id);
            let fields = match validate_pem_bundle(&pem, "cert_pem")
                .and_then(&prepare)
            {
                Ok(fields) => fields,
                Err(err) => {
                    tracing::warn!(cert_id = %id, %err, "skipping stored certificate PEM during backfill");
                    continue;
                },
            };
            Entity::update_many()
                .set(fields)
                .filter(Column::Id.eq(id))
                .filter(Column::CertPem.eq(pem))
                .exec(db)
                .await?;
        }
    }
    Ok(())
}
