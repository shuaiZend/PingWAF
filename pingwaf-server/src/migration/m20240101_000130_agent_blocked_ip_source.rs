//! Adds `agent_blocked_ips.source`, the provenance of one dynamic-block row.
//!
//! `heartbeat` rows are the agent's report mirror and are replaced on every
//! heartbeat; `manual` rows were written by `POST /blocked-ips/block` and must
//! not be deleted by that reconciliation. Before this column there was no way
//! to tell them apart, so a heartbeat that did not yet report a just-issued
//! manual block deleted its mirror row (issue #169).

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(AgentBlockedIps::Table)
                    .add_column(
                        ColumnDef::new(AgentBlockedIps::Source)
                            .string_len(16)
                            .not_null()
                            .default("heartbeat"),
                    )
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(AgentBlockedIps::Table)
                    .drop_column(AgentBlockedIps::Source)
                    .to_owned(),
            )
            .await
    }
}

#[derive(DeriveIden)]
enum AgentBlockedIps {
    Table,
    Source,
}
