//! Rebuilds the inventory metadata for existing PEM uploads.

use sea_orm::{
    ColumnTrait, Condition, EntityTrait, QueryFilter, QueryOrder, QuerySelect,
};
use sea_orm_migration::prelude::*;
use uuid::Uuid;

use crate::api::validation::validate_pem_bundle;
use crate::models::site_certificates::{ActiveModel, Column, Entity};

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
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
                let Ok(meta) = validate_pem_bundle(&pem, "cert_pem") else {
                    tracing::warn!(cert_id = %id, "skipping invalid stored certificate PEM");
                    continue;
                };
                let mut fields = ActiveModel::default();
                fields.set_pem_metadata(meta);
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

    async fn down(&self, _manager: &SchemaManager) -> Result<(), DbErr> {
        // The corrected values are valid under the previous schema as well.
        Ok(())
    }
}
