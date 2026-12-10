package store

import (
	"context"
	"fmt"
	"strings"

	"lactssl/internal/util"
)

// MigrationReport 汇总一次 v2 敏感数据迁移的结果。
type MigrationReport struct {
	// Scanned 是满足“非空且不是 v2”条件的记录数。
	Scanned int
	// Rewritten 是成功改写为 v2 的记录数。
	Rewritten int
	// Skipped 是并发修改导致 CAS 失败，或无需改写的记录数。
	Skipped int
	// Failed 是解密/加密失败的记录数，对应数据保持原样以便下次重试。
	Failed int
}

// migrationBatchSize 控制每次查询与事务包含的记录数。
const migrationBatchSize = 200

// migrationColumnTargets 是需要从 v1/明文迁移到 v2 的列。
// 表名与列名均为包内常量，不接收外部输入。
var migrationColumnTargets = []struct {
	table  string
	column string
}{
	{"users", "totp_secret"},
	{"certificates", "key_pem"},
	{"private_cas", "key_pem"},
	{"dns_accounts", "config"},
	{"deploy_accounts", "config"},
	{"acme_cas", "eab_hmac"},
	{"zotrus_orders", "key_pem"},
	{"security_events", "smtp_snapshot"},
}

// migrationExactSettingKeys 是需要迁移的精确设置键。
var migrationExactSettingKeys = []string{
	"smtp.password",
	"notify.channels",
	"acme.eab_hmac",
	"gotify.token",
	"serverchan.sendkey",
}

// migrationGlobSettingKeys 是需要迁移的设置键 GLOB 模式。
var migrationGlobSettingKeys = []string{
	"acme.ca.*.eab_hmac",
	"acme.account_key.*",
}

// MigrateSecretsV2 把明文敏感字段改写为 v2。需要 Vault 已解锁；
// v1 兼容已移除，已有 enc:v1 记录会被跳过并保持原样，需人工重新配置。
// 迁移按批提交、可重复执行，失败记录保持原样。
func (s *Store) MigrateSecretsV2(ctx context.Context) (MigrationReport, error) {
	var report MigrationReport
	if s.Cipher == nil {
		return report, ErrCipherUnavailable
	}
	for _, target := range migrationColumnTargets {
		if err := s.migrateColumnV2(ctx, target.table, target.column, &report); err != nil {
			return report, err
		}
	}
	if err := s.migrateSettingKeysV2(ctx, &report); err != nil {
		return report, err
	}
	return report, nil
}

// migrateColumnV2 按主键游标分批迁移一张表的单个列。
func (s *Store) migrateColumnV2(ctx context.Context, table, column string, report *MigrationReport) error {
	selectSQL := fmt.Sprintf(`SELECT id,%s FROM %s
		WHERE id>? AND %s<>'' AND %s NOT LIKE 'enc:v2:%%'
		ORDER BY id LIMIT ?`, column, table, column, column)
	updateSQL := fmt.Sprintf(`UPDATE %s SET %s=? WHERE id=? AND %s=?`, table, column, column)

	type item struct {
		id    int64
		value string
	}
	var lastID int64
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		rows, err := s.DB.QueryContext(ctx, selectSQL, lastID, migrationBatchSize)
		if err != nil {
			return err
		}
		items := make([]item, 0, migrationBatchSize)
		for rows.Next() {
			var value item
			if err := rows.Scan(&value.id, &value.value); err != nil {
				_ = rows.Close()
				return err
			}
			items = append(items, value)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		_ = rows.Close()
		if len(items) == 0 {
			return nil
		}
		lastID = items[len(items)-1].id

		tx, err := s.DB.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		for _, value := range items {
			report.Scanned++
			encrypted, ok := s.migrateSecretValue(value.value, report)
			if !ok {
				continue
			}
			res, err := tx.ExecContext(ctx, updateSQL, encrypted, value.id, value.value)
			if err != nil {
				report.Failed++
				continue
			}
			if affected, _ := res.RowsAffected(); affected == 0 {
				report.Skipped++
			} else {
				report.Rewritten++
			}
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
}

// migrateSettingKeysV2 按 key 游标分批迁移敏感设置。
func (s *Store) migrateSettingKeysV2(ctx context.Context, report *MigrationReport) error {
	keyColumn := s.DB.Dialect().QuoteIdent("key")
	valueColumn := s.DB.Dialect().QuoteIdent("value")

	filter, filterArgs := settingKeyFilter(keyColumn)
	selectSQL := fmt.Sprintf(`SELECT %s,%s FROM settings
		WHERE %s>? AND %s<>'' AND %s NOT LIKE 'enc:v2:%%' AND (%s)
		ORDER BY %s LIMIT ?`, keyColumn, valueColumn, keyColumn, valueColumn, valueColumn, filter, keyColumn)
	updateSQL := fmt.Sprintf(`UPDATE settings SET %s=? WHERE %s=? AND %s=?`, valueColumn, keyColumn, valueColumn)

	lastKey := ""
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		args := make([]any, 0, len(filterArgs)+2)
		args = append(args, lastKey)
		args = append(args, filterArgs...)
		args = append(args, migrationBatchSize)
		rows, err := s.DB.QueryContext(ctx, selectSQL, args...)
		if err != nil {
			return err
		}
		type item struct {
			key   string
			value string
		}
		items := make([]item, 0, migrationBatchSize)
		for rows.Next() {
			var value item
			if err := rows.Scan(&value.key, &value.value); err != nil {
				_ = rows.Close()
				return err
			}
			items = append(items, value)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		_ = rows.Close()
		if len(items) == 0 {
			return nil
		}
		lastKey = items[len(items)-1].key

		tx, err := s.DB.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		for _, value := range items {
			report.Scanned++
			encrypted, ok := s.migrateSecretValue(value.value, report)
			if !ok {
				continue
			}
			res, err := tx.ExecContext(ctx, updateSQL, encrypted, value.key, value.value)
			if err != nil {
				report.Failed++
				continue
			}
			if affected, _ := res.RowsAffected(); affected == 0 {
				report.Skipped++
			} else {
				report.Rewritten++
			}
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
}

// migrateSecretValue 解密旧值并重新加密。ok=false 时已计入 Failed 或 Skipped。
func (s *Store) migrateSecretValue(value string, report *MigrationReport) (string, bool) {
	// v1 兼容已移除，无法再解密；保留原值并计入跳过，避免反复报错。
	if strings.HasPrefix(value, util.PrefixV1) {
		report.Skipped++
		return "", false
	}
	plain, err := s.decryptSecret(value)
	if err != nil {
		report.Failed++
		return "", false
	}
	encrypted, err := s.encryptSecret(plain)
	if err != nil {
		report.Failed++
		return "", false
	}
	if encrypted == value {
		report.Skipped++
		return "", false
	}
	// 没有配置 Vault 时 Encrypt 只会产出 v1。已有密文保持原样，
	// 避免重复迁移把 v1 反复重写；明文仍会正常升级为 v1。
	if util.IsEncrypted(value) && !util.IsV2(encrypted) {
		report.Skipped++
		return "", false
	}
	return encrypted, true
}

// settingKeyFilter 生成敏感设置键的匹配条件与参数。
func settingKeyFilter(keyColumn string) (string, []any) {
	parts := make([]string, 0, 2)
	args := make([]any, 0, len(migrationExactSettingKeys)+len(migrationGlobSettingKeys))
	if len(migrationExactSettingKeys) > 0 {
		placeholders := strings.TrimSuffix(strings.Repeat("?,", len(migrationExactSettingKeys)), ",")
		parts = append(parts, keyColumn+" IN ("+placeholders+")")
		for _, key := range migrationExactSettingKeys {
			args = append(args, key)
		}
	}
	for _, pattern := range migrationGlobSettingKeys {
		parts = append(parts, keyColumn+" GLOB ?")
		args = append(args, pattern)
	}
	return strings.Join(parts, " OR "), args
}
