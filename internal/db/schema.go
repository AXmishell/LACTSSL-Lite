package db

// cryptoKeysTableDDL 是密钥环元数据表定义。
const cryptoKeysTableDDL = `CREATE TABLE IF NOT EXISTS crypto_keys (
	id TEXT PRIMARY KEY,
	version INTEGER NOT NULL DEFAULT 1,
	status TEXT NOT NULL DEFAULT 'active',
	algorithm TEXT NOT NULL DEFAULT 'aes-256-gcm',
	check_value TEXT NOT NULL,
	passphrase_wrap TEXT NOT NULL,
	recovery_wrap TEXT NOT NULL DEFAULT '',
	created_at DATETIME NOT NULL,
	rotated_at DATETIME,
	retired_at DATETIME
)`

// cryptoKeysActiveIndexDDL 保证同一时间只有一个活动密钥。
const cryptoKeysActiveIndexDDL = `CREATE UNIQUE INDEX IF NOT EXISTS idx_crypto_keys_active ON crypto_keys(status) WHERE status='active'`

// sqliteStatements 是基础表结构与索引定义。
//
// 操作日志与进程日志统一存放在 logs 表，用 category='operation'|'runtime' 区分。
// 旧版本的 system_logs 表不再创建：Lite 版不做历史数据迁移，已有库中的旧表
// 与其索引不会被自动删除或改写，新代码也不再读写这张表。
func sqliteStatements() []string {
	return []string{
		`CREATE TABLE IF NOT EXISTS users (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			email TEXT NOT NULL UNIQUE,
			password_hash TEXT NOT NULL,
			totp_secret TEXT NOT NULL DEFAULT '',
			totp_enabled INTEGER NOT NULL DEFAULT 0,
			token_version INTEGER NOT NULL DEFAULT 1,
			created_at DATETIME NOT NULL,
			updated_at DATETIME NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS settings (
			key TEXT PRIMARY KEY,
			value TEXT NOT NULL
		)`,
		// crypto_keys 保存 v2 数据库加密的密钥元数据。只保存 KDF 参数、
		// 盐与包装后的 DEK，不保存口令、恢复密钥或明文 DEK。
		cryptoKeysTableDDL,
		// 同一时间只允许一个活动密钥。
		cryptoKeysActiveIndexDDL,
		`CREATE TABLE IF NOT EXISTS plugin_installations (
			kind TEXT NOT NULL,
			id TEXT NOT NULL,
			version TEXT NOT NULL,
			filename TEXT NOT NULL,
			sha256 TEXT NOT NULL,
			asset_sha256 TEXT NOT NULL DEFAULT '',
			source TEXT NOT NULL,
			repo_url TEXT NOT NULL DEFAULT '',
			index_revision INTEGER NOT NULL DEFAULT 0,
			index_digest TEXT NOT NULL DEFAULT '',
			entry_digest TEXT NOT NULL DEFAULT '',
			installed_at DATETIME NOT NULL,
			updated_at DATETIME NOT NULL,
			PRIMARY KEY (kind, id)
		)`,
		`CREATE TABLE IF NOT EXISTS plugin_file_meta (
			kind TEXT NOT NULL,
			filename TEXT NOT NULL,
			name TEXT NOT NULL DEFAULT '',
			version TEXT NOT NULL DEFAULT '',
			entries TEXT NOT NULL DEFAULT '[]',
			sha256 TEXT NOT NULL DEFAULT '',
			updated_at DATETIME NOT NULL,
			PRIMARY KEY (kind, filename)
		)`,
		`CREATE TABLE IF NOT EXISTS plugin_metadata (
			kind TEXT NOT NULL,
			id TEXT NOT NULL,
			version TEXT NOT NULL DEFAULT '',
			name TEXT NOT NULL DEFAULT '',
			manifest TEXT NOT NULL DEFAULT '',
			updated_at DATETIME NOT NULL,
			PRIMARY KEY (kind, id)
		)`,
		`CREATE TABLE IF NOT EXISTS sessions (
			id TEXT PRIMARY KEY,
			user_id INTEGER NOT NULL,
			ip TEXT NOT NULL DEFAULT '',
			user_agent TEXT NOT NULL DEFAULT '',
			strong_auth INTEGER NOT NULL DEFAULT 0,
			reauth_until DATETIME,
			created_at DATETIME NOT NULL,
			last_seen_at DATETIME NOT NULL,
			expires_at DATETIME NOT NULL,
			revoked_at DATETIME,
			login_ip TEXT NOT NULL DEFAULT '',
			previous_ip TEXT NOT NULL DEFAULT '',
			ip_switched_at DATETIME,
			revoked_reason TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE TABLE IF NOT EXISTS security_events (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			user_id INTEGER NOT NULL,
			kind TEXT NOT NULL,
			fingerprint TEXT NOT NULL DEFAULT '',
			ip TEXT NOT NULL DEFAULT '',
			user_agent TEXT NOT NULL DEFAULT '',
			detail TEXT NOT NULL DEFAULT '{}',
			recipients TEXT NOT NULL DEFAULT '[]',
			channels TEXT NOT NULL DEFAULT '[]',
			notify INTEGER NOT NULL DEFAULT 1,
			attempts INTEGER NOT NULL DEFAULT 0,
			last_error TEXT NOT NULL DEFAULT '',
			deliveries TEXT NOT NULL DEFAULT '{}',
			smtp_snapshot TEXT NOT NULL DEFAULT '',
			created_at DATETIME NOT NULL,
			next_attempt_at DATETIME,
			delivered_at DATETIME
		)`,
		`CREATE TABLE IF NOT EXISTS passkeys (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			user_id INTEGER NOT NULL,
			name TEXT NOT NULL DEFAULT '',
			credential_id TEXT NOT NULL UNIQUE,
			credential TEXT NOT NULL,
			created_at DATETIME NOT NULL,
			last_used_at DATETIME
		)`,
		`CREATE TABLE IF NOT EXISTS dns_accounts (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			name TEXT NOT NULL,
			provider TEXT NOT NULL,
			config TEXT NOT NULL,
			remark TEXT NOT NULL DEFAULT '',
			verify_status TEXT NOT NULL DEFAULT '',
			verify_message TEXT NOT NULL DEFAULT '',
			verify_mode TEXT NOT NULL DEFAULT '',
			verified_at DATETIME,
			created_at DATETIME NOT NULL,
			updated_at DATETIME NOT NULL
		)`,
		// dns_zone_bindings 是“域名 → DNS 账户”的声明式映射。
		// zone 已规范化（小写、无尾点、无通配符），match_mode=suffix 表示
		// 覆盖该 zone 及其子域，exact 表示只匹配该域名。
		`CREATE TABLE IF NOT EXISTS dns_zone_bindings (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			dns_account_id INTEGER NOT NULL,
			zone TEXT NOT NULL,
			match_mode TEXT NOT NULL DEFAULT 'suffix',
			priority INTEGER NOT NULL DEFAULT 0,
			source TEXT NOT NULL DEFAULT 'manual',
			enabled INTEGER NOT NULL DEFAULT 1,
			created_at DATETIME NOT NULL,
			updated_at DATETIME NOT NULL,
			UNIQUE(zone, dns_account_id)
		)`,
		`CREATE TABLE IF NOT EXISTS deploy_accounts (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			name TEXT NOT NULL,
			type TEXT NOT NULL,
			config TEXT NOT NULL,
			remark TEXT NOT NULL DEFAULT '',
			verify_status TEXT NOT NULL DEFAULT '',
			verify_message TEXT NOT NULL DEFAULT '',
			verify_mode TEXT NOT NULL DEFAULT '',
			verified_at DATETIME,
			created_at DATETIME NOT NULL,
			updated_at DATETIME NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS private_cas (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			name TEXT NOT NULL,
			common_name TEXT NOT NULL,
			organization TEXT NOT NULL DEFAULT '',
			country TEXT NOT NULL DEFAULT '',
			key_type TEXT NOT NULL DEFAULT 'ecdsa',
			source TEXT NOT NULL DEFAULT 'generated',
			serial TEXT NOT NULL DEFAULT '',
			parent_id INTEGER NOT NULL DEFAULT 0,
			ca_type TEXT NOT NULL DEFAULT 'root',
			path_len INTEGER NOT NULL DEFAULT 1,
			not_for_issuing INTEGER NOT NULL DEFAULT 0,
			cert_pem TEXT NOT NULL,
			key_pem TEXT NOT NULL,
			not_before DATETIME NOT NULL,
			not_after DATETIME NOT NULL,
			crl_number INTEGER NOT NULL DEFAULT 0,
			created_at DATETIME NOT NULL,
			updated_at DATETIME NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS trusted_cas (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			name TEXT NOT NULL,
			subject TEXT NOT NULL DEFAULT '',
			issuer TEXT NOT NULL DEFAULT '',
			serial TEXT NOT NULL DEFAULT '',
			fingerprint TEXT NOT NULL UNIQUE,
			cert_pem TEXT NOT NULL,
			not_before DATETIME NOT NULL,
			not_after DATETIME NOT NULL,
			created_at DATETIME NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS certificates (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			task_id INTEGER NOT NULL DEFAULT 0,
			domains TEXT NOT NULL,
			primary_domain TEXT NOT NULL,
			issuer TEXT NOT NULL DEFAULT '',
			ca TEXT NOT NULL DEFAULT '',
			source TEXT NOT NULL DEFAULT 'task',
			private_ca_id INTEGER NOT NULL DEFAULT 0,
			cert_pem TEXT NOT NULL,
			key_pem TEXT NOT NULL,
			fullchain_pem TEXT NOT NULL,
			serial TEXT NOT NULL DEFAULT '',
			not_before DATETIME NOT NULL,
			not_after DATETIME NOT NULL,
			status TEXT NOT NULL DEFAULT 'valid',
			revoked_at DATETIME,
			revoke_reason INTEGER NOT NULL DEFAULT 0,
			created_at DATETIME NOT NULL
		)`,
		// 吊销记录独立于证书行：删除/清理证书不能把 CRL/OCSP 中的吊销状态一起删掉。
		`CREATE TABLE IF NOT EXISTS revocations (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			ca_id INTEGER NOT NULL,
			serial TEXT NOT NULL,
			revoked_at DATETIME NOT NULL,
			reason INTEGER NOT NULL DEFAULT 0,
			created_at DATETIME NOT NULL,
			UNIQUE(ca_id, serial)
		)`,
		`CREATE TABLE IF NOT EXISTS tasks (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			name TEXT NOT NULL,
			domains TEXT NOT NULL,
			challenge TEXT NOT NULL DEFAULT 'dns01',
			dns_account_id INTEGER NOT NULL DEFAULT 0,
			dns_routes TEXT NOT NULL DEFAULT '[]',
			ca TEXT NOT NULL DEFAULT 'letsencrypt',
			ca_pool_id INTEGER NOT NULL DEFAULT 0,
			key_type TEXT NOT NULL DEFAULT 'ecdsa',
			no_key_storage INTEGER NOT NULL DEFAULT 0,
			auto_renew INTEGER NOT NULL DEFAULT 1,
			renew_days INTEGER NOT NULL DEFAULT 30,
			deploy_ids TEXT NOT NULL DEFAULT '[]',
			pipeline TEXT NOT NULL DEFAULT '[]',
			flow_mode TEXT NOT NULL DEFAULT 'standard',
			target_flow TEXT NOT NULL DEFAULT '{}',
			enabled INTEGER NOT NULL DEFAULT 1,
			status TEXT NOT NULL DEFAULT 'pending',
			message TEXT NOT NULL DEFAULT '',
			last_run_at DATETIME,
			next_run_at DATETIME,
			cert_id INTEGER NOT NULL DEFAULT 0,
			created_at DATETIME NOT NULL,
			updated_at DATETIME NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS task_certificate_links (
			task_id INTEGER NOT NULL,
			cert_id INTEGER NOT NULL,
			created_at DATETIME NOT NULL,
			PRIMARY KEY (task_id, cert_id)
		)`,
		`CREATE TABLE IF NOT EXISTS deploy_records (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			cert_id INTEGER NOT NULL DEFAULT 0,
			deploy_account_id INTEGER NOT NULL DEFAULT 0,
			account_name TEXT NOT NULL DEFAULT '',
			task_id INTEGER NOT NULL DEFAULT 0,
			status TEXT NOT NULL,
			message TEXT NOT NULL DEFAULT '',
			created_at DATETIME NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS monitors (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			name TEXT NOT NULL,
			target TEXT NOT NULL,
			interval_hours INTEGER NOT NULL DEFAULT 24,
			enabled INTEGER NOT NULL DEFAULT 1,
			status TEXT NOT NULL DEFAULT 'pending',
			message TEXT NOT NULL DEFAULT '',
			expires_at DATETIME,
			issuer TEXT NOT NULL DEFAULT '',
			allow_internal INTEGER NOT NULL DEFAULT 0,
			last_check_at DATETIME,
			next_check_at DATETIME,
			created_at DATETIME NOT NULL,
			cert_pem TEXT NOT NULL DEFAULT '',
			cert_meta TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE TABLE IF NOT EXISTS logs (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			category TEXT NOT NULL DEFAULT 'operation',
			source TEXT NOT NULL,
			ref_type TEXT NOT NULL DEFAULT '',
			ref_id INTEGER NOT NULL DEFAULT 0,
			level TEXT NOT NULL DEFAULT 'info',
			message TEXT NOT NULL,
			fields TEXT NOT NULL DEFAULT '',
			request_id TEXT NOT NULL DEFAULT '',
			created_at DATETIME NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS acme_cas (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			public_id TEXT NOT NULL UNIQUE,
			name TEXT NOT NULL,
			directory_url TEXT NOT NULL,
			eab_required INTEGER NOT NULL DEFAULT 0,
			eab_kid TEXT NOT NULL DEFAULT '',
			eab_hmac TEXT NOT NULL DEFAULT '',
			created_at DATETIME NOT NULL,
			updated_at DATETIME NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS ca_pools (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			public_id TEXT NOT NULL UNIQUE,
			name TEXT NOT NULL,
			strategy TEXT NOT NULL DEFAULT 'round_robin',
			cursor INTEGER NOT NULL DEFAULT 0,
			enabled INTEGER NOT NULL DEFAULT 1,
			created_at DATETIME NOT NULL,
			updated_at DATETIME NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS ca_pool_items (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			pool_id INTEGER NOT NULL,
			ca_value TEXT NOT NULL,
			priority INTEGER NOT NULL DEFAULT 0,
			weight INTEGER NOT NULL DEFAULT 1,
			enabled INTEGER NOT NULL DEFAULT 1,
			created_at DATETIME NOT NULL,
			updated_at DATETIME NOT NULL,
			UNIQUE(pool_id, ca_value),
			FOREIGN KEY(pool_id) REFERENCES ca_pools(id) ON DELETE CASCADE
		)`,
		`CREATE INDEX IF NOT EXISTS idx_ca_pool_items_pool ON ca_pool_items(pool_id, priority, id)`,
		// ca_rate_limits 保存管理员维护的公共 CA 实际限速值，仅用于界面参考。
		// 同一 CA、作用域、指标、端点与窗口只保留一条，避免重复录入。
		`CREATE TABLE IF NOT EXISTS ca_rate_limits (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			ca_value TEXT NOT NULL,
			scope TEXT NOT NULL,
			metric TEXT NOT NULL,
			endpoint TEXT NOT NULL DEFAULT '',
			limit_value INTEGER NOT NULL DEFAULT 0,
			window_seconds INTEGER NOT NULL DEFAULT 0,
			burst INTEGER NOT NULL DEFAULT 0,
			note TEXT NOT NULL DEFAULT '',
			source TEXT NOT NULL DEFAULT 'manual',
			created_at DATETIME NOT NULL,
			updated_at DATETIME NOT NULL,
			UNIQUE(ca_value, scope, metric, endpoint, window_seconds)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_ca_rate_limits_ca ON ca_rate_limits(ca_value, id)`,
		// ca_rate_limit_observations 保存从 429 错误详情中解析出的观测建议。
		// 只有 pending 状态的记录会展示给管理员，采纳后才写入 ca_rate_limits。
		`CREATE TABLE IF NOT EXISTS ca_rate_limit_observations (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			ca_value TEXT NOT NULL,
			scope TEXT NOT NULL,
			metric TEXT NOT NULL,
			endpoint TEXT NOT NULL DEFAULT '',
			limit_value INTEGER NOT NULL DEFAULT 0,
			window_seconds INTEGER NOT NULL DEFAULT 0,
			burst INTEGER NOT NULL DEFAULT 0,
			retry_after_seconds INTEGER NOT NULL DEFAULT 0,
			detail TEXT NOT NULL DEFAULT '',
			status TEXT NOT NULL DEFAULT 'pending',
			observed_at DATETIME NOT NULL,
			created_at DATETIME NOT NULL,
			updated_at DATETIME NOT NULL,
			UNIQUE(ca_value, scope, metric, endpoint, window_seconds)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_ca_rate_limit_observations_pending
			ON ca_rate_limit_observations(status, observed_at, id)`,
		// zotrus_orders 保存等待用户手动添加 DNS 记录的零信订单。
		// 私钥在 Store 层加密。
		`CREATE TABLE IF NOT EXISTS zotrus_orders (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			task_id INTEGER NOT NULL,
			domains TEXT NOT NULL DEFAULT '[]',
			key_type TEXT NOT NULL DEFAULT 'ecdsa',
			order_url TEXT NOT NULL DEFAULT '',
			account_uri TEXT NOT NULL DEFAULT '',
			finalize_url TEXT NOT NULL DEFAULT '',
			certificate_url TEXT NOT NULL DEFAULT '',
			key_pem TEXT NOT NULL DEFAULT '',
			csr_der TEXT NOT NULL DEFAULT '',
			challenges TEXT NOT NULL DEFAULT '[]',
			status TEXT NOT NULL DEFAULT 'pending',
			error TEXT NOT NULL DEFAULT '',
			created_at DATETIME NOT NULL,
			updated_at DATETIME NOT NULL
		)`,
		// dns_cleanup_records 记录挑战流程写入的 DNS 记录，流程结束或失败后
		// 由后台任务重试删除，避免上游记录泄漏。
		`CREATE TABLE IF NOT EXISTS dns_cleanup_records (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			task_id INTEGER NOT NULL DEFAULT 0,
			zotrus_order_id INTEGER NOT NULL DEFAULT 0,
			dns_account_id INTEGER NOT NULL DEFAULT 0,
			domain TEXT NOT NULL DEFAULT '',
			name TEXT NOT NULL DEFAULT '',
			record_type TEXT NOT NULL DEFAULT 'TXT',
			value TEXT NOT NULL DEFAULT '',
			zone TEXT NOT NULL DEFAULT '',
			relative_name TEXT NOT NULL DEFAULT '',
			ttl INTEGER NOT NULL DEFAULT 0,
			token TEXT NOT NULL DEFAULT '',
			key_auth TEXT NOT NULL DEFAULT '',
			reason TEXT NOT NULL DEFAULT '',
			state TEXT NOT NULL DEFAULT 'active',
			attempts INTEGER NOT NULL DEFAULT 0,
			last_error TEXT NOT NULL DEFAULT '',
			next_attempt_at DATETIME,
			created_at DATETIME NOT NULL,
			updated_at DATETIME NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id, last_seen_at)`,
		`CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at)`,
		`CREATE INDEX IF NOT EXISTS idx_security_events_created ON security_events(created_at)`,
		`CREATE INDEX IF NOT EXISTS idx_security_events_user_created ON security_events(user_id, created_at)`,
		`CREATE INDEX IF NOT EXISTS idx_security_events_user_fingerprint ON security_events(user_id, fingerprint, created_at)`,
		`CREATE INDEX IF NOT EXISTS idx_security_events_pending ON security_events(notify, next_attempt_at, delivered_at)`,
		`CREATE INDEX IF NOT EXISTS idx_passkeys_user ON passkeys(user_id, created_at)`,
		`CREATE INDEX IF NOT EXISTS idx_cert_not_after ON certificates(not_after)`,
		`CREATE INDEX IF NOT EXISTS idx_revocations_ca ON revocations(ca_id, revoked_at)`,
		`CREATE INDEX IF NOT EXISTS idx_cert_task ON certificates(task_id)`,
		`CREATE INDEX IF NOT EXISTS idx_task_cert_link_cert ON task_certificate_links(cert_id)`,
		`CREATE INDEX IF NOT EXISTS idx_task_next_run ON tasks(next_run_at)`,
		`CREATE INDEX IF NOT EXISTS idx_monitor_next_run ON monitors(next_check_at)`,
		// 合并后的日志查询总是先按 category 过滤，复合索引把 category 放在
		// 首列才能同时服务列表、导出游标与清理边界。
		`CREATE INDEX IF NOT EXISTS idx_logs_category_created ON logs(category, created_at, id)`,
		`CREATE INDEX IF NOT EXISTS idx_logs_category_id ON logs(category, id)`,
		`CREATE INDEX IF NOT EXISTS idx_logs_category_source_created ON logs(category, source, created_at)`,
		`CREATE INDEX IF NOT EXISTS idx_logs_category_level_created ON logs(category, level, created_at)`,
		`CREATE INDEX IF NOT EXISTS idx_deploy_cert ON deploy_records(cert_id)`,
		`CREATE INDEX IF NOT EXISTS idx_zotrus_orders_task ON zotrus_orders(task_id, created_at)`,
		// certificate_bundles 保存 SM2 双证书包的附加证书。
		// 主 certificates 行保存 ECC 证书，本表保存 SM2 签名/加密证书；
		// 私钥在 Store 层加密，读取时解密。
		`CREATE TABLE IF NOT EXISTS certificate_bundles (
			cert_id INTEGER PRIMARY KEY,
			bundle_type TEXT NOT NULL DEFAULT 'sm2-dual',
			sign_cert_pem TEXT NOT NULL DEFAULT '',
			sign_key_pem TEXT NOT NULL DEFAULT '',
			sign_fullchain_pem TEXT NOT NULL DEFAULT '',
			enc_cert_pem TEXT NOT NULL DEFAULT '',
			enc_key_pem TEXT NOT NULL DEFAULT '',
			enc_fullchain_pem TEXT NOT NULL DEFAULT '',
			created_at DATETIME NOT NULL
		)`,
		// zotrus_sm2_orders 保存零信 SM2 双证书订单的签名/加密两套材料。
		// 基础 zotrus_orders 行继续保存 ECC 证书材料；私钥在 Store 层加密。
		`CREATE TABLE IF NOT EXISTS zotrus_sm2_orders (
			order_id INTEGER PRIMARY KEY,
			sign_key_pem TEXT NOT NULL DEFAULT '',
			sign_csr_der TEXT NOT NULL DEFAULT '',
			sign_certificate_url TEXT NOT NULL DEFAULT '',
			enc_key_pem TEXT NOT NULL DEFAULT '',
			enc_csr_der TEXT NOT NULL DEFAULT '',
			enc_certificate_url TEXT NOT NULL DEFAULT '',
			created_at DATETIME NOT NULL,
			updated_at DATETIME NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_dns_zone_bindings_account ON dns_zone_bindings(dns_account_id)`,
		`CREATE INDEX IF NOT EXISTS idx_dns_zone_bindings_zone ON dns_zone_bindings(zone)`,
		// 唯一索引把同一任务/订单下重复写入的 DNS 记录折叠为一行；
		// due 索引服务后台按状态与下次重试时间扫描待删除记录。
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_dns_cleanup_unique
			ON dns_cleanup_records(task_id, zotrus_order_id, name, record_type, value)`,
		`CREATE INDEX IF NOT EXISTS idx_dns_cleanup_due
			ON dns_cleanup_records(state, next_attempt_at, id)`,
		`CREATE INDEX IF NOT EXISTS idx_dns_cleanup_task
			ON dns_cleanup_records(task_id)`,
		`CREATE INDEX IF NOT EXISTS idx_dns_cleanup_order
			ON dns_cleanup_records(zotrus_order_id)`,
	}
}

// schemaStatements 返回建表语句。
func schemaStatements() []string {
	return sqliteStatements()
}
