//! Separates the gRPC listener certificate from the dashboard certificate.
//!
//! Before this migration both listeners served the newest active row in
//! `control_plane_certificates`: changing the console HTTPS certificate changed
//! the gRPC certificate on the next restart, breaking agents that pinned the
//! old self-signed certificate. `purpose` lets the two listeners keep
//! independent active certificates.
//!
//! Existing deployments already have one active console certificate and agents
//! pinning it. Copying that row into a `grpc` row preserves the currently served
//! grpc certificate across the upgrade; later console rotations no longer touch
//! it.

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

const ADD_PURPOSE_SQL: &str = "ALTER TABLE control_plane_certificates \
     ADD COLUMN IF NOT EXISTS purpose VARCHAR(20) NOT NULL DEFAULT 'console'";

const ADD_INDEX_SQL: &str = "CREATE INDEX IF NOT EXISTS \
     idx_control_plane_certificates_purpose_active \
     ON control_plane_certificates (purpose, is_active)";

// Copy the newest active console row (the one the gRPC listener was serving)
// into a dedicated grpc row. A fresh database has no rows, so nothing is
// inserted. `NOT EXISTS` keeps a rerun from creating duplicates.
const BACKFILL_GRPC_SQL: &str = "INSERT INTO control_plane_certificates ( \
       id, purpose, source, cert_pem, key_pem, subject_dn, common_name, sans, \
       serial, fingerprint_sha256, not_before, not_after, is_active, \
       created_by, created_at \
     ) \
     SELECT gen_random_uuid(), 'grpc', source, cert_pem, key_pem, subject_dn, \
            common_name, sans, serial, fingerprint_sha256, not_before, \
            not_after, TRUE, NULL, now() \
     FROM control_plane_certificates \
     WHERE purpose = 'console' AND is_active = TRUE \
       AND NOT EXISTS ( \
           SELECT 1 FROM control_plane_certificates WHERE purpose = 'grpc' \
       ) \
     ORDER BY created_at DESC \
     LIMIT 1";

const DELETE_GRPC_SQL: &str =
    "DELETE FROM control_plane_certificates WHERE purpose = 'grpc'";

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let db = manager.get_connection();
        db.execute_unprepared(ADD_PURPOSE_SQL).await?;
        db.execute_unprepared(ADD_INDEX_SQL).await?;
        db.execute_unprepared(BACKFILL_GRPC_SQL).await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let db = manager.get_connection();
        // The old schema only serves the console certificate; drop the
        // dedicated grpc rows rather than accidentally treating them as console
        // certificates.
        db.execute_unprepared(DELETE_GRPC_SQL).await?;
        db.execute_unprepared(
            "DROP INDEX IF EXISTS idx_control_plane_certificates_purpose_active",
        )
        .await?;
        manager
            .alter_table(
                Table::alter()
                    .table(ControlPlaneCertificates::Table)
                    .drop_column(ControlPlaneCertificates::Purpose)
                    .to_owned(),
            )
            .await
    }
}

#[derive(DeriveIden)]
enum ControlPlaneCertificates {
    Table,
    Purpose,
}

#[cfg(test)]
mod tests {
    use super::*;
    use sea_orm::{Database, DbBackend, Statement, TransactionTrait};

    #[tokio::test]
    #[ignore = "requires PostgreSQL via PINGWAF_TEST_DATABASE_URL"]
    async fn copies_only_the_newest_active_console_certificate() {
        let url = std::env::var("PINGWAF_TEST_DATABASE_URL").unwrap();
        let db = Database::connect(url).await.unwrap();
        let txn = db.begin().await.unwrap();
        txn.execute_unprepared(
            "CREATE TEMP TABLE control_plane_certificates (
                id uuid PRIMARY KEY,
                source varchar(20) NOT NULL DEFAULT 'self_signed',
                cert_pem text NOT NULL,
                key_pem text NOT NULL,
                subject_dn varchar(500) NOT NULL,
                common_name varchar(255),
                sans jsonb NOT NULL,
                serial varchar(128) NOT NULL,
                fingerprint_sha256 varchar(64) NOT NULL,
                not_before timestamptz NOT NULL,
                not_after timestamptz NOT NULL,
                is_active boolean NOT NULL DEFAULT false,
                created_by uuid,
                created_at timestamptz NOT NULL
            )",
        )
        .await
        .unwrap();
        txn.execute_unprepared(
            "INSERT INTO control_plane_certificates
                (id, source, cert_pem, key_pem, subject_dn, common_name, sans,
                 serial, fingerprint_sha256, not_before, not_after,
                 is_active, created_by, created_at)
             VALUES
                ('00000000-0000-4000-8000-000000000001', 'uploaded',
                 'CERT_OLD', 'KEY_OLD', 'CN=old', 'old', '[]', '01',
                 repeat('a', 64), '2026-01-01T00:00:00Z',
                 '2027-01-01T00:00:00Z', true, NULL,
                 '2026-01-01T00:00:00Z'),
                ('00000000-0000-4000-8000-000000000002', 'uploaded',
                 'CERT_NEW', 'KEY_NEW', 'CN=new', 'new', '[]', '02',
                 repeat('b', 64), '2026-01-01T00:00:00Z',
                 '2027-01-01T00:00:00Z', true, NULL,
                 '2026-01-02T00:00:00Z'),
                ('00000000-0000-4000-8000-000000000003', 'self_signed',
                 'CERT_INACTIVE', 'KEY_INACTIVE', 'CN=inactive', 'inactive',
                 '[]', '03', repeat('c', 64), '2026-01-01T00:00:00Z',
                 '2027-01-01T00:00:00Z', false, NULL,
                 '2026-01-03T00:00:00Z')",
        )
        .await
        .unwrap();

        let manager = SchemaManager::new(&txn);
        Migration.up(&manager).await.unwrap();

        let rows = txn
            .query_all(Statement::from_string(
                DbBackend::Postgres,
                "SELECT purpose, cert_pem, fingerprint_sha256, is_active
                 FROM control_plane_certificates
                 ORDER BY cert_pem",
            ))
            .await
            .unwrap();
        assert_eq!(rows.len(), 4);
        let grpc: Vec<_> = rows
            .iter()
            .filter(|row| {
                row.try_get::<String>("", "purpose").unwrap() == "grpc"
            })
            .collect();
        assert_eq!(grpc.len(), 1);
        assert_eq!(
            grpc[0].try_get::<String>("", "cert_pem").unwrap(),
            "CERT_NEW"
        );
        assert_eq!(
            grpc[0].try_get::<String>("", "fingerprint_sha256").unwrap(),
            "b".repeat(64)
        );
        assert!(grpc[0].try_get::<bool>("", "is_active").unwrap());
        assert!(rows.iter().all(|row| {
            let purpose = row.try_get::<String>("", "purpose").unwrap();
            purpose == "console" || purpose == "grpc"
        }));

        // Rerunning the migration must not create another gRPC trust anchor.
        Migration.up(&manager).await.unwrap();
        let count = txn
            .query_one(Statement::from_string(
                DbBackend::Postgres,
                "SELECT count(*)::bigint AS count
                 FROM control_plane_certificates WHERE purpose = 'grpc'",
            ))
            .await
            .unwrap()
            .unwrap()
            .try_get::<i64>("", "count")
            .unwrap();
        assert_eq!(count, 1);

        txn.rollback().await.unwrap();
    }
}
