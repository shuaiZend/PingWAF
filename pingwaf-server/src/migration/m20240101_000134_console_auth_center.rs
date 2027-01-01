//! Console Auth Center consumer security state.
//!
//! Three additive Console-owned tables; legacy `console_oidc_*` tables and
//! the auth-center platform tables are not modified. These tables are
//! security state and must never enter ordinary configuration snapshots.

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let conn = manager.get_connection();
        conn.execute_unprepared(
            r#"CREATE TABLE console_auth_center_states (
                   state_hash text PRIMARY KEY,
                   binding_id uuid NOT NULL,
                   settings_config_version bigint NOT NULL,
                   provider_config_version bigint NOT NULL,
                   binding_config_version bigint NOT NULL,
                   nonce text NOT NULL,
                   pkce_verifier text NOT NULL,
                   redirect_after text NOT NULL,
                   link_user_id uuid REFERENCES users(id) ON DELETE CASCADE,
                   initiator_admin_user_id uuid REFERENCES users(id) ON DELETE CASCADE,
                   initiator_token_version bigint,
                   created_at timestamptz NOT NULL,
                   expires_at timestamptz NOT NULL,
                   CONSTRAINT console_auth_center_states_link_shape CHECK (
                       (link_user_id IS NULL
                        AND initiator_admin_user_id IS NULL
                        AND initiator_token_version IS NULL)
                       OR
                       (link_user_id IS NOT NULL
                        AND initiator_admin_user_id IS NOT NULL
                        AND initiator_token_version IS NOT NULL)
                   )
               )"#,
        )
        .await?;
        conn.execute_unprepared(
            "CREATE INDEX console_auth_center_states_expires_idx
             ON console_auth_center_states (expires_at)",
        )
        .await?;

        conn.execute_unprepared(
            r#"CREATE TABLE console_auth_center_identities (
                   id uuid PRIMARY KEY,
                   user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                   binding_id uuid NOT NULL,
                   issuer text NOT NULL,
                   subject text NOT NULL,
                   email_at_link text,
                   created_at timestamptz NOT NULL,
                   last_login_at timestamptz,
                   UNIQUE (binding_id, issuer, subject),
                   UNIQUE (user_id, binding_id)
               )"#,
        )
        .await?;
        conn.execute_unprepared(
            "CREATE INDEX console_auth_center_identities_user_idx
             ON console_auth_center_identities (user_id)",
        )
        .await?;

        conn.execute_unprepared(
            r#"CREATE TABLE console_auth_center_codes (
                   code_hash text PRIMARY KEY,
                   user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                   binding_id uuid NOT NULL,
                   identity_id uuid NOT NULL,
                   settings_config_version bigint NOT NULL,
                   provider_config_version bigint NOT NULL,
                   binding_config_version bigint NOT NULL,
                   token_version bigint NOT NULL,
                   redirect_after text NOT NULL,
                   created_at timestamptz NOT NULL,
                   expires_at timestamptz NOT NULL,
                   used_at timestamptz
               )"#,
        )
        .await?;
        conn.execute_unprepared(
            "CREATE INDEX console_auth_center_codes_expires_idx
             ON console_auth_center_codes (expires_at)",
        )
        .await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let conn = manager.get_connection();
        conn.execute_unprepared(
            "DROP TABLE IF EXISTS console_auth_center_codes,
             console_auth_center_identities, console_auth_center_states",
        )
        .await?;
        Ok(())
    }
}
