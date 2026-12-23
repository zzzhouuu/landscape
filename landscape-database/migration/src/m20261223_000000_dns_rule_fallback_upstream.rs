use sea_orm_migration::prelude::*;

use crate::tables::dns_rule::DNSRuleConfigs;

/// Adds the optional upstream a DNS rule asks when its own does not respond.
#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        if !manager.has_column("dns_rule_configs", "fallback_upstream_id").await? {
            manager
                .alter_table(
                    Table::alter()
                        .table(DNSRuleConfigs::Table)
                        .add_column(
                            ColumnDef::new(DNSRuleConfigs::FallbackUpstreamId).uuid().null(),
                        )
                        .to_owned(),
                )
                .await?;
        }
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        if manager.has_column("dns_rule_configs", "fallback_upstream_id").await? {
            manager
                .alter_table(
                    Table::alter()
                        .table(DNSRuleConfigs::Table)
                        .drop_column(DNSRuleConfigs::FallbackUpstreamId)
                        .to_owned(),
                )
                .await?;
        }
        Ok(())
    }
}
