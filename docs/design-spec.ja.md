> 正本（英語版）: [design-spec.md](./design-spec.md)

# リリース差分セキュリティレビュー 構築・インターフェース仕様書（Phase 0）

本書は [security_check_concept.md](../security_check_concept.md) の概念設計を、Antigravity Plugin + `invoke_subagent` + Rust 単一バイナリ CLI（`sec-diff-review`）へ落とし込むための Phase 0 契約仕様を定める（Python 等のスクリプト言語への依存は持たない）。

- **パイロット対象スタック**: Rust
- **対象プラットフォーム**: Linux（単一バイナリ）
- **配布形態**: 将来的に Antigravity Plugin としてそのままバンドル可能なリポジトリ構成

---

## 1. リポジトリ & Plugin レイアウト

```text
vuln_check/
├── plugin.json                                      # 将来の Plugin 化用マニフェスト（Phase 3/4 で有効化）
├── rules/
│   └── AGENTS.md                                    # ① 常駐ルール（承認ゲート・秘密禁止・作業領域削除）
├── skills/
│   └── security-diff-review/
│       ├── SKILL.md                                 # ② 実行手順・見積り承認・サブエージェント並列起動・人間確認
│       └── references/
│           ├── cwe-owasp-map.md                     # 第7章 公開資料対応・Rust レビュー観点一覧（版管理）
│           ├── prompts/                             # Stage 1 / Stage 2 プロンプト雛形
│           └── schemas/                             # 第8章 JSON Schema 一式
│               ├── manifest.schema.json
│               ├── stage1-batch.schema.json
│               ├── stage2-verify.schema.json
│               └── merged-findings.schema.json
├── tools/
│   └── sec-diff-review/                             # ③ Rust 単一バイナリ CLI クレート
├── config/
│   └── sec-review.example.toml                      # ④ リポジトリ設定テンプレート
└── docs/
    └── design-spec.md                               # 本仕様書
```

---

## 2. 作業領域（`work_dir`）レイアウトと機密管理

原則 11（作業成果物の機密扱い）および第 9・10 章（再開性・監査可能性）に基づき、1 回のレビュー実行につき専用の作業ディレクトリを作成する。

- **配置場所**: 対象リポジトリのバージョン管理対象外（既定例: `/tmp/sec-diff-review/<run_id>` または設定で指定した利用者専用ディレクトリ、パーミッション `0700`）。
- **削除対象と保持対象の分離**:

```text
<work_dir>/
├── state.json                    # [保持] 進行状況・再開チェックポイント（原子的書き込み）
├── manifest.json                 # [保持] 固定リビジョン・バッチ定義・除外/読込不可一覧・見積り・監査メタデータ
├── source/                       # [削除対象] cleanup で安全削除するソース類
│   ├── full/                     #   リリース版全文（UTF-8 / LF 正規化済み）
│   ├── diff/                     #   ファイルごとの統一差分（UTF-8 / LF 正規化済み）
│   └── context/                  #   未変更層の読み取り専用コピー（chmod a-w）
├── batches/                      # [保持] 分割結果（batch-001.json ...）と呼び出しインデックス
│   ├── call-index.json
│   └── batch-001.json
├── stage1/                       # [保持] 第1段階バッチ出力（batch-001.findings.json ...）
├── stage2/                       # [保持] 第2段階独立検証出力（<finding_id>.verify.json ...）
├── merged/                       # [保持] 統合・blame 済みデータ
│   ├── findings.merged.json
│   └── findings.blamed.json
└── report/                       # [保持] 最終成果物
    ├── report.html               #   単一 HTML レポート
    ├── findings.csv              #   一覧 CSV
    └── human-review.json         #   第8段階 高重大度の人間確認記録（任意追記）
```

### 原子的書き込みと再開規約
- `state.json` および各段階の JSON 出力は、同一ディレクトリ内の一時ファイル（`*.tmp.<pid>`）へ書き出し後、`rename(2)` で原子的に置換する。
- 再開時は **`state.json` に `completed` と記録された単位のみ** をスキップし、記録にない古い中間ファイルは信頼せず再実行する（概念設計 第11章「増分出力と再開」準拠）。

---

## 3. 設定ファイル仕様（`sec-review.toml`）

対象リポジトリごとに 1 ファイル配置（または CLI 引数 `--config` で指定）する。

| セクション | キー | 型 | 必須 | 説明 |
| --- | --- | --- | --- | --- |
| `[repository]` | `name` | string | 必須 | リポジトリ識別名（レポート・監査記録用） |
| `[repository]` | `enabled` | bool | 必須 | `false` の場合はレビュー対象外として明示終了 |
| `[repository]` | `stack` | string | 必須 | 対象スタック（パイロットは `"rust"`） |
| `[repository]` | `default_base_ref` | string | 任意 | 既定の基準 ref（例: `"origin/main"`） |
| `[repository]` | `encoding` | string | 任意 | 既定の入力文字コード（既定: `"utf-8"`、例: `"shift_jis"`） |
| `[scope]` | `include_extensions` | string[] | 必須 | 対象拡張子（例: `[".rs", ".toml"]`） |
| `[scope]` | `context_dirs` | string[] | 必須 | 未変更層として読み取り専用コピーするディレクトリ |
| `[[scope.exclude]]` | `glob` | string | 任意 | 除外するファイルパターン |
| `[[scope.exclude]]` | `reason` | string | 任意 | 除外理由（レポートの「対象外」欄へ必ず出力） |
| `[batching]` | `max_diff_bytes` | integer | 必須 | 1 バッチあたりの最大差分バイト数（決定的なサイズ分割基準） |
| `[batching]` | `max_files_per_batch` | integer | 必須 | 1 バッチあたりの最大ファイル数上限 |
| `[execution]` | `max_parallel_reviewers` | integer | 必須 | Stage 1 並列上限 |
| `[execution]` | `max_parallel_verifiers` | integer | 必須 | Stage 2 並列上限 |
| `[execution]` | `model_tier` | string | 任意 | `invoke_subagent` の `Model` 指定（`"inherit"`, `"pro"`, `"flash"`, `"flash_lite"`） |
| `[execution]` | `data_egress_scope` | string | 必須 | 外部モデルへ送信する範囲の説明（実行前承認に表示） |
| `[standards]` | `owasp_top10_version` | string | 必須 | 参照する OWASP Top 10 の版（例: `"2021"`） |
| `[standards]` | `cwe_version` | string | 必須 | 参照する CWE の版（例: `"4.16"`） |
| `[standards]` | `asvs_version` | string | 必須 | 参照する OWASP ASVS の版（例: `"4.0.3"`） |
| `[standards]` | `severity_scale` | string | 必須 | 重大度尺度（例: `"cvss-v3.1-3tier"`） |
| `[[suppression_rules]]` | `id` | string | 任意 | 「報告しない」組織基準の番号（例: `"SUP-001"`） |
| `[[suppression_rules]]` | `description` | string | 任意 | 条件の説明 |
| `[[suppression_rules]]` | `reason` | string | 任意 | 報告しない理由（検証役が根拠として引用可能） |

---

## 4. Rust CLI（`sec-diff-review`）サブコマンド仕様

すべてのサブコマンドは標準エラー出力（`stderr`）に構造化ログを出し、機械可読なサマリーを標準出力（`stdout`、JSON）または指定ファイルへ出力する。

### 4.1 共通オプション
- `--config <PATH>`: `sec-review.toml` のパス
- `--work-dir <PATH>`: 作業ディレクトリ
- `--repo <PATH>`: 対象 Git リポジトリのパス（既定: カレントディレクトリ）

### 4.2 サブコマンド一覧

| サブコマンド | 対応段階 | 主な引数 | 出力・副作用 |
| --- | --- | --- | --- |
| `prepare` | ①固定・②準備 | `--base <REF> --release <REF>` | `base_sha` / `release_sha` を単一コミットへ固定。変更ファイル一覧を抽出し、`source/full/` と `source/diff/` へ UTF-8/LF 正規化出力。改行のみ変更は `excluded_files` に理由付き記録。読めないファイルは `unreadable_files` に記録。`manifest.json` 作成。 |
| `context` | ③文脈出力 | （共通オプションのみ） | `manifest.json` の `release_sha` から `scope.context_dirs` を `source/context/` へ UTF-8 展開し、ファイル・ディレクトリを読み取り専用（`0444`/`0555`）化。 |
| `split` | ④分割・見積り | （共通オプションのみ） | 対象変更ファイルと `source/context/` から簡易呼び出しインデックス（`batches/call-index.json`）を生成。サイズ基準で決定的にバッチ分割（`batches/batch-NNN.json`）し、`manifest.json` へバッチ定義と事前見積り（対象ファイル数・差分行数・バッチ数・想定エージェント呼出数）を追記。見積り JSON を `stdout` 出力。 |
| `dispatch` | ⑤⑥タスク払出 | `--stage <1\|2>` | `state.json` を参照し、未完了タスクのみを最大並列数分だけ払い出す。`--stage 2` では Stage 1 出力から**「場所と主張だけ」を機械抽出した独立ペイロード**（`stage2/inputs/<finding_id>.input.json`）を生成し、レビュアーの推論を構造的に遮断する。 |
| `ingest` | ⑤⑥出力検証・保存 | `--stage <1\|2> --task-id <ID> --input <PATH>` | サブエージェントが生成した JSON を Rust の厳格な型（`serde` + 制約）で検証し、合格なら正規配置先へ原子的保存して `state.json` を `completed` に更新。不合格なら構造化エラーと終了コード `23` を返す。 |
| `verify` | 機械検査 | `--mode <stage1\|final>` | **`stage1` モード**: カバレッジ網羅検査（全対象ファイルが `stage1/` に存在するか）＋全指摘の `file`/`line`/`original_line` を `source/full/` と照合（行番号ずれ補正案を提示）＋秘密スキャン。<br>**`final` モード**: `merged/` と `report/` 全体の秘密スキャン（0 件確認）＋統合整合性検査。検査結果 JSON を `stdout` 出力。 |
| `merge` | ⑦機械統合 | （共通オプションのみ） | `stage1/` と `stage2/` を統合し、同一ファイル・同一行（または近接行）・同一 CWE の重複を自動統合。元の指摘を `children` として保持し、最大重大度を採用。`merged/findings.merged.json` 出力。 |
| `blame` | ⑨由来特定 | （共通オプションのみ） | `merged/findings.merged.json` の各指摘に対し `git blame -w`（空白・改行無視）を実行。行番号ずれは `original_line` で補正。基準以前から存在する行は `"既存"`、削除された行への指摘は `"削除"` と記録。`merged/findings.blamed.json` 出力。 |
| `report` | ⑩レポート | （共通オプションのみ） | `manifest.json` + `merged/findings.blamed.json` + `report/human-review.json`（存在する場合）から、単一 HTML（`report/report.html`、反証済みは `<details>` 折りたたみ、対象外/未確認/読めなかったファイル欄、監査メタデータ含む）と CSV（`report/findings.csv`）を生成。 |
| `cleanup` | 後始末 | `--force`（任意） | `work_dir/source/` 配下（`full/`, `diff/`, `context/`）のみを削除。パーミッションを読み取り専用から戻してから安全削除する。`manifest.json` / `stage1/` / `stage2/` / `merged/` / `report/` は保持。 |

### 4.3 終了コード規約

| 終了コード | 意味 | オーケストレータの扱い |
| --- | --- | --- |
| `0` | 正常終了（検査合格） | 次段階へ進む |
| `1` | 一般エラー（引数不備・設定不正・Git 実行失敗等） | 異常停止しユーザーへ報告 |
| `2` | リポジトリ設定で `enabled = false` | 対象外として正常終了扱い |
| `10` | `prepare` で読めないファイルが存在（処理自体は継続し `unreadable_files` へ記録済み） | ユーザーへ警告しつつ、レポート「未確認」欄へ出力 |
| `20` | `verify` 失敗: カバレッジ欠けあり | 欠けたファイルのみ部分再レビュー |
| `21` | `verify` 失敗: 行番号・行原文の不一致あり | 該当バッチの再確認または補正・未確認化 |
| `22` | `verify` 失敗: **秘密情報（APIキー・秘密鍵等）の混入検知** | **即時停止**（レポート公開禁止、該当箇所をマスク修正） |
| `23` | `ingest` 失敗: サブエージェント出力のスキーマ・制約不備 | 該当タスクを 1 回リトライ、再失敗なら「未確認 / 未確定」として記録 |

---

## 5. 純 Rust CLI + `invoke_subagent` オーケストレーション設計

Python 等の別ランタイムを持たず、**決定的な状態遷移・独立性フィルタリング・スキーマ検証はすべて Rust CLI に集約**し、Skill（`SKILL.md`）の手順に従って親エージェントが `invoke_subagent` で並列実行する。

1. **承認ゲート（Skill 側で事前実施）**:
   - `prepare` → `context` → `split` を先に実行して見積り JSON を取得し、対象リポジトリ・固定リビジョン・ファイル数・差分行数・バッチ数・想定エージェント数・利用モデルと送信範囲をユーザーへ提示。**明示的な承認を得るまでサブエージェントを起動しない**。
2. **専用サブエージェント定義（`define_subagent`）**:
   - Stage 1 レビュアー・Stage 2 検証役はそれぞれ読み取り中心（書き込みは指定出力ファイルのみ、対象コード実行禁止）の役割で定義する。
3. **Stage 1（並列レビュー）**:
   - `sec-diff-review dispatch --stage 1` で未完了バッチを `max_parallel_reviewers` 件ずつ取得し、`invoke_subagent` で並列起動。
   - 各サブエージェントは指定された一時パスへ JSON を出力し、親へは短い完了通知のみ返す（親コンテキスト圧迫を防止）。
   - 親は `sec-diff-review ingest --stage 1 --task-id <batch_id> --input <tmp_path>` を呼び、Rust 側で厳格検証＋原子的保存＋`state.json` 更新を行う。失敗（終了コード `23`）時は 1 回リトライし、再失敗したバッチのファイルは「未確認（理由付き）」として記録（原則 10）。
4. **機械検査 & 部分再レビュー**:
   - `sec-diff-review verify --mode stage1` を実行。
   - 終了コード `20`（カバレッジ欠け）の場合、欠けファイルだけを集めた補完バッチを `dispatch` して 1 回だけ再レビューし再検査。残存した欠けは「未確認」に残す。
   - 終了コード `22`（秘密混入）の場合は即時停止してユーザーへ報告。
5. **Stage 2（独立検証）**:
   - `sec-diff-review dispatch --stage 2` を実行。Rust CLI が `needs_upper_layer_verification == true` の指摘だけを抽出し、**「`file` / `line` / `original_line` / `cwe_id` / `claim` / `verification_target` / `verification_question`」のみを含む独立ペイロード JSON**を生成する（レビュアーの推論過程・他検証役の判断をコードで完全遮断: 原則 9）。
   - 親は各ペイロードを新しいクリーンな `invoke_subagent` へ並列起動（`max_parallel_verifiers` 上限）し、結果を `sec-diff-review ingest --stage 2` で検証・永続化する。判定不能・エラー時は `status: "uncertain"`（未確定）＋残りの確認事項として記録。
6. **統合・由来特定・最終検査・レポート**:
   - `merge` → `blame` → `report` → `verify --mode final`（秘密 0 件確認）を実行。
   - 高重大度（`high`）の未反証指摘一覧をユーザーへ提示し、第 8 段階（人間確認）と `cleanup` を実施する。

---

## 6. 第 6 章（実行による検証）との接続境界

第 6 章（⑪ 実行による検証）は本 Phase 0〜3 の静的レビュー基盤には含めず、以下のデータ契約だけで疎結合に接続する。

- **入力契約**: `merged/findings.blamed.json` から `severity == "high"` かつ `verification.status != "refuted"` の指摘のみを抽出して渡す。
- **出力契約**: 静的レビューの成果物は変更せず、別ファイル（例: `dynamic/execution-results.json`）に再現結果（`confirmed` / `not_reproduced` / `flaky`、再現入力・手順の参照）を保存し、`report` 生成時に任意マージして表示する。
- **隔離前提**: [container_isolation_notes.md](../container_isolation_notes.md) の方針に従い、Kata（Cloud Hypervisor）または gVisor + 内部専用ネットワーク＋許可リストプロキシの隔離基盤が整うまで実行検証は無効とする。
