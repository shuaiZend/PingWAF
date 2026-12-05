//! Derives the stored domains of manual uploads from leaf DNS SANs.

use sea_orm::Set;
use sea_orm_migration::prelude::*;

use super::m20240101_000123_backfill_certificate_metadata::backfill_uploaded_certificates;
use crate::api::ssl::uploaded_cert_domain;
use crate::models::site_certificates::ActiveModel;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        backfill_uploaded_certificates(manager, |meta| {
            Ok(ActiveModel {
                domain: Set(uploaded_cert_domain(&meta)?),
                ..Default::default()
            })
        })
        .await
    }

    async fn down(&self, _manager: &SchemaManager) -> Result<(), DbErr> {
        Ok(())
    }
}
