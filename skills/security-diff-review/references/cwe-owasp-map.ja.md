> 正本（英語版）: [cwe-owasp-map.md](./cwe-owasp-map.md)

# Rust レビュー観点・CWE / OWASP 対応表

本資料は [security_check_concept.md](../../../../security_check_concept.md) 第 7 章の方針に基づき、Rust パイロット対象リポジトリの静的差分セキュリティレビューで用いる分類体系・重大度尺度・観点一覧を定める。

---

## 1. 参照する公開資料と版

| 資料 | 採用版 | 用途 |
| --- | --- | --- |
| CWE (Common Weakness Enumeration) | 4.16 | 指摘の `cwe_id` と定義の根拠 |
| OWASP Top 10 | 2021 | Web / サービス系観点の大分類 |
| OWASP ASVS | 4.0.3 | 認証・認可・セッション・入力検証・暗号の網羅性確認 |
| OWASP Cheat Sheet Series | 現行参照（実行日記録） | 推奨対応（`recommendation`）の根拠 |
| CVSS | v3.1 | 3 段階重大度（`high` / `medium` / `low`）の基準 |

---

## 2. 重大度 3 段階と CVSS v3.1 の対応

| 本ツールの `severity` | CVSS v3.1 目安 | 判定の目安（静的候補時点） |
| --- | --- | --- |
| `high` | 7.0 – 10.0 (High / Critical) | 認証回避、他者データへの認可なき読み書き、任意コード実行 / SQL・コマンドインジェクション、`unsafe` 起因のメモリ破壊、秘密鍵・認証情報の漏洩 |
| `medium` | 4.0 – 6.9 (Medium) | 制限付き情報露出、条件付き SSRF / パストラバーサル、弱い暗号/乱数、外部入力で到達可能なパニック DoS・資源枯渇、CSRF 防御不備 |
| `low` | 0.1 – 3.9 (Low) | 防御深層の欠如、エラー詳細の軽微な露出、到達条件が極めて限定的な境界チェック不足 |

---

## 3. Rust 対象レビュー観点と CWE / OWASP 対応表

| `category` | OWASP Top 10 (2021) | 代表 CWE | Rust 固有の着眼点・典型的な落とし穴 |
| --- | --- | --- | --- |
| `access-control` | A01 Broken Access Control | CWE-862, CWE-639, CWE-285 | Axum / Actix / Tonic 等のハンドラやミドルウェアでの認可チェック漏れ、IDOR（パス/クエリ ID の所有者検証欠如）、権限昇格 |
| `path-traversal` | A01 / A03 | CWE-22, CWE-434 | **`Path::join` に外部由来の絶対パスを渡すとベースパスが無視される挙動**、`..` やシンボリックリンクの未正規化、`canonicalize` 後のプレフィックス検証漏れ |
| `injection` | A03 Injection | CWE-89, CWE-78, CWE-79, CWE-94 | `format!` による生 SQL 組み立て（`sqlx::query` / `diesel::sql_query` のバインド変数未使用）、`Command::new("sh").arg("-c")` への外部入力結合、HTML/テンプレートの無エスケープ出力 |
| `unsafe-memory-safety` | (Top 10 分類外) | CWE-787, CWE-125, CWE-416, CWE-415, CWE-704 | `unsafe` ブロック・FFI 境界でのポインタ境界/アライメント/ライフタイム違反、`slice::from_raw_parts` の長さ検証不備、`mem::transmute` による不正値生成、`Send`/`Sync` の誤った手動実装 |
| `integer-overflow` | (Top 10 分類外) | CWE-190, CWE-681 | リリースビルドでラップアラウンドする算術演算、**`as` キャストによる符号反転・上位ビット切り捨て**（特にバッファサイズ・配列長・課金/残高計算での `usize`/`i64`/`u32` 変換） |
| `crypto-random-tls` | A02 Cryptographic Failures | CWE-327, CWE-330, CWE-295, CWE-208, CWE-916 | 非暗号論的乱数（`SmallRng`, 固定シード）のトークン/鍵生成への使用、TLS 証明書検証無効化（`danger_accept_invalid_certs(true)`）、秘密比較での通常 `==`（定数時間比較未使用）、弱いハッシュ |
| `auth-session` | A07 Identification and Authentication Failures | CWE-287, CWE-347, CWE-384, CWE-613 | JWT の署名アルゴリズム固定漏れ（`alg: none` 等）や `aud`/`iss`/`exp` 未検証、セッション固定・失効漏れ |
| `secrets-misconfig` | A05 Security Misconfiguration / A02 | CWE-798, CWE-16, CWE-942 | ソースコードや設定ファイルへの API キー・トークン・秘密鍵のハードコード、CORS の過度な許可（`*` + credentials）、デバッグ機能のリリース有効化 |
| `logging-info-exposure` | A09 / A04 | CWE-532, CWE-200, CWE-209 | **`#[derive(Debug)]` を付けた構造体を `tracing`/`log` へ出力することによる資格情報・個人情報のログ露出**、内部エラー詳細やスタックトレースのクライアント返却 |
| `ssrf` | A10 Server-Side Request Forgery | CWE-918 | `reqwest` 等への外部指定 URL 直接渡し、リダイレクト先のプライベート IP / メタデータ IP（`169.254.169.254`）検証漏れ |
| `deserialization-integrity` | A08 Software and Data Integrity Failures | CWE-502, CWE-915 | 信頼できない入力の `serde` デシリアライズでの型・フィールド制約漏れ（マスアサインメント相当）、署名未検証データの読み込み |
| `dos-panic-resource` | A04 Insecure Design | CWE-248, CWE-770, CWE-1333, CWE-674 | 外部入力で到達可能な `unwrap()`/`expect()`/スライス直接添字アクセスによるサービスパニック、無制限の `Vec::with_capacity` / リクエストボディ読み込み、`tokio::spawn` の無制限生成、再帰・正規表現による過負荷 |
| `concurrency-race` | (Top 10 分類外) | CWE-362, CWE-367, CWE-833 | TOCTOU（存在確認後のファイル操作等）、`.await` をまたぐ `std::sync::Mutex` 保持によるデッドロック/スレッド枯渇、ロック順序不整合 |
| `csrf-redirect` | A01 Broken Access Control | CWE-352, CWE-601 | 状態変更エンドポイントの CSRF 保護欠如、未検証 URL へのオープンリダイレクト |

---

## 4. 報告・検証時の共通ルール

- **第 1 段階（発見役）**: 迷う場合は落とさず低い `confidence`（例: `0.3`〜`0.5`）で報告し、呼び出し元・上位ミドルウェア確認が必要なら `needs_upper_layer_verification: true` を立てる。
- **第 2 段階（検証役）**: 呼び出し元・型定義・ミドルウェアを固定リビジョンの読み取り専用ソースで確認し、具体的なファイル・行を `citations` に引用する。組織の除外規則に該当する場合は `suppression_rule_id` に規則 ID を記す。
- **秘密の非混入**: ソース中に鍵や資格情報を見つけても、出力には**変数名・設定キー名・ファイルと行だけ**を書き、値そのものは絶対に含めない。

---

## 5. 変更履歴

| 版 | 日付 | 変更内容 | 参照資料 |
| --- | --- | --- | --- |
| 1.0.0 | 2026-12-09 | Rust パイロット向け初版作成 | CWE 4.16, OWASP Top 10 (2021), OWASP ASVS 4.0.3, CVSS v3.1 |
