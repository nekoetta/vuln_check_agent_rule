> 正本（英語版）: [README.md](./README.md)

# リリース差分セキュリティレビュー (`vuln_check`)

Git のリリース差分（`基準 ref -> リリース ref`）に対する決定的な 2 段階静的セキュリティレビュー基盤と、任意の強隔離 microVM 動的実行検証ハーネス（第 11 段階）を統合したツール群です。

**Python 非依存・Rust ファースト**の Antigravity Plugin 構成として設計されており、決定的な前処理・機械検査・状態管理・独立性強制・レポート生成はすべて単一バイナリの Rust CLI が担い、LLM エージェントは広範な発見（Stage 1）と独立した反証検証（Stage 2）に専念します。

---

## アーキテクチャ

決定性・監査可能性・低コンテキスト消費を両立するため、責務を 4 層に分離しています。

| 層 | 配置場所 | 責務 |
| --- | --- | --- |
| **1. 常駐ガードレール Rule** | `rules/AGENTS.md` | 既定非実行、実行前の見積り・送信範囲承認ゲート、第 1・2 段階の完全静的制約、秘密情報 0 件ポリシー、作業コピーの必須クリーンアップ |
| **2. Agent Skill & プロンプト** | `skills/security-diff-review/`<br>`skills/security-exec-verify/` | 実行ランブック、CWE/OWASP/CVSS レビュー観点（Rust パイロット）、JSON Schema、Stage 1 / Stage 2 サブエージェント用プロンプト雛形 |
| **3. 単一バイナリ Rust CLI** | `tools/sec-diff-review/`<br>`tools/sec-exec-verify/` | 決定的な Git 前処理、サイズ基準バッチ分割、独立タスク払出、厳格なスキーマ検証、機械検査、統合、`git blame`、HTML/CSV 生成、Kata microVM 実行ハーネス |
| **4. リポジトリ & ターゲット設定** | `config/*.toml` | 対象拡張子、理由付き除外規則、文脈ディレクトリ、並列度、モデル/データ送信範囲、公開資料の版、動的検出器・資源上限 |

### End-to-End フロー

```mermaid
flowchart TD
    Refs["Git 基準 ref .. リリース ref"] --> Prep["sec-diff-review: prepare / context / split\nSHA固定・UTF-8/LF正規化・RO文脈・サイズ基準分割"]
    Prep --> Gate{"実行前見積り承認ゲート\n(既定非実行)"}
    Gate -->|承認| S1["Stage 1: 並列バッチレビュアー\n(広く拾う・行原文を厳密転記)"]
    S1 --> Ing1["sec-diff-review: ingest & verify (stage1)\n型検証・網羅100%・行原文照合・秘密0件スキャン"]
    Ing1 --> Disp2["sec-diff-review: dispatch (stage2)\n推論を除去し、場所と1文の主張だけを抽出"]
    Disp2 --> S2["Stage 2: 独立検証役\n(新規コンテキスト・読み取り専用ソース参照)"]
    S2 --> Post["sec-diff-review: merge / blame / report / verify (final) / cleanup\n単一HTML + CSV生成・ソースコピー安全削除"]
    Post --> High["高重大度・未反証の指摘"]
    High -.->|任意の第11段階| Dyn["sec-exec-verify (Kata 4.4.0 microVM)\n隔離再現検証 -> dynamic/execution-results.json"]
    Dyn -.->|静的結果を改変せずバッジのみマージ| Post
```

---

## リポジトリ構成

```text
.
├── plugin.json                                     # Antigravity プラグインマニフェスト
├── rules/
│   └── AGENTS.md                                   # 薄い常駐セキュリティガードレール
├── skills/
│   ├── security-diff-review/                       # 第1〜10段階 静的差分レビュー Skill
│   │   ├── SKILL.md
│   │   └── references/
│   │       ├── cwe-owasp-map.md                    # Rust レビュー観点 & CWE/OWASP/CVSS 対応表（.ja.md あり）
│   │       ├── prompts/                            # Stage 1 / Stage 2 サブエージェント雛形
│   │       └── schemas/                            # JSON Schema（manifest, stage1, stage2, merged）
│   └── security-exec-verify/                       # 任意の第11段階 隔離実行検証 Skill
│       ├── SKILL.md
│       └── references/schemas/
│           └── execution-results.schema.json
├── tools/
│   ├── sec-diff-review/                            # 静的レビュー CLI（10 サブコマンド）
│   └── sec-exec-verify/                            # 隔離 microVM 検証 CLI（5 サブコマンド）
├── config/
│   ├── sec-review.example.toml                     # 静的レビュー用リポジトリ設定テンプレート
│   └── dynamic-target.example.toml                 # 第11段階 動的ターゲット設定テンプレート
├── sandbox/
│   ├── base/Dockerfile                             # 最小非 root 疎通確認イメージ（uid 10001）
│   └── pilot-target/                               # microVM テスト用最小 Rust QA ターゲット
└── docs/
    ├── design-spec.md                              # CLI 契約・work_dir 構成・終了コード仕様（.ja.md あり）
    └── isolation-setup.md                          # WSL2 + containerd + Kata 4.4.0 (CLH) 構築手順（.ja.md あり）
```

---

## 前提環境とビルド

### 静的レビュー (`sec-diff-review`)
- Linux
- Rust ツールチェーン（`cargo` / `rustc`, Rust 2024 edition）
- `git`

### 任意の動的実行検証 (`sec-exec-verify`, 第 11 段階)
- KVM（`/dev/kvm`、`kvm` グループ所属または rootful `ctr`）
- `containerd`（`ctr` 同梱）
- Kata Containers 4.4.0（`runtime-rs` `containerd-shim-kata-v2` + Cloud Hypervisor）— [isolation-setup.ja.md](docs/isolation-setup.ja.md) 参照

### リリースバイナリのビルド

```bash
cargo build --release --manifest-path tools/sec-diff-review/Cargo.toml
cargo build --release --manifest-path tools/sec-exec-verify/Cargo.toml
```

生成先:
- `tools/sec-diff-review/target/release/sec-diff-review`
- `tools/sec-exec-verify/target/release/sec-exec-verify`

---

## クイックスタート: 静的リリース差分レビュー

1. `config/sec-review.example.toml` をコピーし、対象リポジトリに合わせて拡張子・`context_dirs`・`exclude` 規則・`data_egress_scope` を設定します。
2. バージョン管理外の作業ディレクトリに対して決定的な前処理と見積りを実行します。

```bash
CLI="./tools/sec-diff-review/target/release/sec-diff-review"
CFG="./sec-review.toml"
WORK="/tmp/sec-diff-review/run-001"
REPO="/path/to/target-repo"

"$CLI" --config "$CFG" --work-dir "$WORK" --repo "$REPO" prepare --base main --release release
"$CLI" --config "$CFG" --work-dir "$WORK" --repo "$REPO" context
"$CLI" --config "$CFG" --work-dir "$WORK" --repo "$REPO" split
```

3. 見積りと `manifest.json` を確認・承認したうえで、`security-diff-review` Skill（`skills/security-diff-review/SKILL.md`）の手順に沿ってレビューを実行します。

### `sec-diff-review` 終了コード

| 終了コード | 意味 |
| --- | --- |
| `0` | 正常終了 / 機械検査合格 |
| `1` | 一般エラー（引数不正・設定不備・Git 失敗） |
| `2` | リポジトリが無効設定（`repository.enabled = false`） |
| `10` | `prepare` で読込不可/バイナリファイルを検知（`manifest.json` へ記録済み） |
| `20` | `verify` 失敗: カバレッジ欠けあり |
| `21` | `verify` 失敗: 指摘の `line` / `original_line` 不一致 |
| `22` | `verify` 失敗: **秘密情報混入を検知**（即時停止・生の秘密値は非出力） |
| `23` | `ingest` 失敗: サブエージェント出力の JSON Schema / 制約違反 |

---

## 任意の第 11 段階: 隔離環境での動的実行検証

`sec-exec-verify` は、外部ネットワーク遮断・秘密非マウントの使い捨て microVM 内で高重大度かつ未反証の指摘のみを再現検証します。通常コンテナ（`runc` / `crun`）での実行は**コードで拒否**されます（終了コード `30`）。

```mermaid
flowchart LR
    Static["merged/findings.blamed.json\n(高重大度かつ未反証のみ)"] --> Pre["preflight\nゲストカーネル != ホストカーネル\n& 非root (uid 10001) を検証"]
    Pre --> Inv["MicroVM #1: investigate\nKata CLH・外部通信なし・秘密なし\n/poc を RW マウント"]
    Inv -->|"成果物のみ越境 (poc/)"| Ver["MicroVM #2..N: verify (x N回)\nまっさらな同一イメージ・外部通信なし\n/poc を RO マウント"]
    Ver --> Gate["安い決定的関門\n検出器 + 複数回再現集計\nconfirmed / flaky / not_reproduced"]
    Gate --> Out["dynamic/execution-results.json"]
    Out --> Rep["sec-diff-review report\n(実行確認バッジを任意マージ)"]
```

```bash
EXEC_CLI="./tools/sec-exec-verify/target/release/sec-exec-verify"
DYN_CFG="./config/dynamic-target.example.toml"

# 1. 強隔離 microVM の事前検証（ゲストカーネル != ホストカーネル、非 root）
"$EXEC_CLI" --config "$DYN_CFG" preflight

# 2. 高重大度・未反証の候補抽出と microVM 実行数見積り
"$EXEC_CLI" --config "$DYN_CFG" extract-targets --work-dir "$WORK"

# 3. 調査 microVM (/poc:rw) と検証 microVM x N (/poc:ro) の実行
"$EXEC_CLI" --config "$DYN_CFG" investigate --work-dir "$WORK" --run-id run-001 --finding-id B001-F002
"$EXEC_CLI" --config "$DYN_CFG" verify --work-dir "$WORK" --run-id run-001 --finding-id B001-F002

# 4. 静的レポートへ実行確認バッジを再マージ & 残存コンテナ一括掃除
"$CLI" --config "$CFG" --work-dir "$WORK" report
"$EXEC_CLI" --config "$DYN_CFG" cleanup --run-id run-001
```

---

## テスト & Lint

```bash
(cd tools/sec-diff-review && cargo test && cargo clippy --all-targets -- -D warnings)
(cd tools/sec-exec-verify && cargo test && cargo clippy --all-targets -- -D warnings)
```

---

## ドキュメント（日本語翻訳版）

- [構築・インターフェース仕様書](docs/design-spec.ja.md)（正本: [design-spec.md](docs/design-spec.md)）
- [Kata Containers 4.4.0 + Cloud Hypervisor 構築手順](docs/isolation-setup.ja.md)（正本: [isolation-setup.md](docs/isolation-setup.md)）
- [リリース差分セキュリティレビュー 概念設計](security_check_concept.ja.md)（正本: [security_check_concept.md](security_check_concept.md)）
- [関連 OSS・公開リポジトリ調査](security_review_agent_references.ja.md)（正本: [security_review_agent_references.md](security_review_agent_references.md)）
- [コンテナ隔離（gVisor / Kata / Firecracker）整理メモ](container_isolation_notes.ja.md)（正本: [container_isolation_notes.md](container_isolation_notes.md)）
- [Rust レビュー観点・CWE / OWASP 対応表](skills/security-diff-review/references/cwe-owasp-map.ja.md)（正本: [cwe-owasp-map.md](skills/security-diff-review/references/cwe-owasp-map.md)）
