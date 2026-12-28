# patch-gate

上流ソースのアップデートによるローカルパッチのサイレントリセットを防ぎ、**Gate 0〜4（上流完全性・厳格適用・監視シンボル接触・保護ファイル改ざん防止・Atomic 昇格＆ロールバック）** を Fail-Closed で検証する依存クレートゼロの Rust 製 CLI です。

## 特徴

- **外部クレート依存ゼロ（純 Rust `std` のみ、`unsafe_code = "forbid"`）**：FIPS 180-4 SHA-256 を内蔵し、サプライチェーンリスクとビルド時間を最小化します。
- **Fail-Closed 判定**：未知キー、可変タグ（40 文字 SHA 以外）、保護ファイル改ざん、排他ロック競合、異ファイルシステム間の `rename(2)` をすべて明示的な終了コードで停止します。
- **失敗時診断バンドル（`prepare-fix`）**：Gate 0〜3 の失敗時に `--3way` 診断（昇格には不使用）・上流差分履歴（32 KiB 上限）・`why` / `invariants`・改ざん禁止ガードレールを 1 つの Markdown へ出力します。

## 終了コード一覧

| 終了コード | 判定 | 意味 |
| :---: | :--- | :--- |
| `0` | `PASS` | 検証通過 |
| `2` | `ERROR` / `SPEC_ERROR` / `MANIFEST_ERROR` | 引数・ファイル・スキーマ不正 |
| `10` | `CONFLICT` | `git apply --check`（緩和オプションなし）失敗 |
| `11` | `ALREADY_UPSTREAMED_CANDIDATE` | `--reverse --check` 通過（廃止候補・人間確認必須） |
| `12` | `WATCHED_SYMBOL_TOUCHED` | `git diff` が `watched_symbols` に接触 |
| `13` | `PROTECTED_FILE_MODIFIED` | 契約テスト・保護対象ファイルの SHA-256 不一致 |
| `14` | `COMMAND_FAILED` | ビルド・テストコマンド失敗 |
| `15` | `READINESS_FAILED_ROLLED_BACK` | 切替後 readiness 失敗（旧世代へ自動ロールバック済） |
| `16` | `LOCK_BUSY` | 排他ロック（`flock`）競合（他プロセスが昇格ロックを保持中） |
| `17` | `CROSS_DEVICE_LINK` | 親ディレクトリと切替先が異なるファイルシステム（`st_dev` 不一致） |
| `18` | `UPSTREAM_PIN_MISMATCH` | `pinned_commit` または `pinned_sha256` と不一致 |
| `19` | `UPSTREAM_SIGNATURE_INVALID` | `verify_signature = true` 時に `git verify-commit HEAD` 失敗 |

## サブコマンド

```bash
# ファイルの SHA-256 を計算
patch-gate hash-file <path>

# Gate 0: manifest.toml の pinned_commit / 署名 / pinned_sha256 を検証
patch-gate gate0 <manifest_file> <repo_or_archive_path> [--summary-json <json_path>] [--log-file <path>]

# Gate 0 (必須) -> Gate 3a -> Gate 1 -> Gate 2 を一括検証（失敗時は診断バンドル出力可）
patch-gate check <repo> <old_ref> <new_ref> <spec_file> \
  --manifest <manifest_file> [--diag-out <md_path>] [--summary-json <json_path>] [--log-file <path>]

# Gate 1〜4 の個別実行
patch-gate gate1 <worktree> <patch_file> [--apply] [--summary-json <json_path>] [--log-file <path>]
patch-gate gate2 <repo> <old_ref> <new_ref> <file:sym1,sym2> [--summary-json <json_path>] [--log-file <path>]
patch-gate gate3-hash <protected_file> <expected_sha256> [--summary-json <json_path>] [--log-file <path>]
patch-gate gate4 <current_link> <new_target> <lock_file> [--summary-json <json_path>] [--log-file <path>]

# standalone manifest モード（npm_dir。v0.2.0+。詳細は後述の Standalone 節）
patch-gate check --manifest <manifest_file> [--summary-json <json_path>] [--log-file <path>]

# 修正提案バンドル（診断用 Markdown）の生成
patch-gate prepare-fix <repo> <old_ref> <new_ref> <spec_file> <reason> <out_md>
```

`gate3_run_command`（Gate 3b のコマンド実行）と Gate 4 の readiness ロールバックはライブラリ API であり、CLI サブコマンドからは到達できません（`gate4` は readiness なしで実行されます）。

## ログ・排他ロック運用

- **実行ログ（`--log-file <path>`）**: 追記専用（`create(true).append(true)`）のプレーンテキスト 1 行ログを出力します。CLI 本体にローテーション機能はないため、定期実行時は `logrotate`（`copytruncate` 指定）または実行単位の日時付きファイル名で管理してください。
- **排他ロック（`gate4` / `LOCK_BUSY` 終了コード `16`）**: `gate4` は `<lock_file>` を開いて OS の排他ファイルロック（`File::try_lock()` / `flock`）を取得し、`pid=<PID>` を書き込みます。正常終了・エラー終了時は `Drop` でロックのみ解放し、`SIGKILL` や電源断時は OS カーネルがプロセス終了と同時にロックを自動解放します。古典的な `flock` + `unlink` の inode 競合（2 プロセスが別 inode に同時ロックを取得してしまうレース）を防ぐため、ロックファイル自体はディスク上に残す設計です。**稼働中・待機中を問わず `<lock_file>` を手動で削除（`rm` / `unlink`）しないでください。**
- **プラットフォーム対応**: `hash-file` / `gate0` / `gate1` / `gate2` / `gate3-hash` / `check` / `prepare-fix` は Unix / Windows のクロスプラットフォームで動作します。`gate4`（OS `flock` + `st_dev` 同一 FS 検証 + symlink 原子的切替）は Unix プラットフォーム専用であり、非 Unix 環境では Fail-Closed でエラー終了（終了コード `2`）します。

## 同梱 Patchset（DSH 用）

- `patchsets/dsh-client-remote-connection/`：CSP `worker-src 'self' blob:` 追加＋`SameSite=Lax` パッチ・Spec・Node.js 契約テスト
- `patchsets/dsh-api-session-controller/`：displayhint キャッシュ・`applyListDelta` 降順維持・`listDelta` フォールバック用 Spec・Node.js 契約テスト（`src/` 3 ファイル差分を適用して再ビルドする運用）
- `patchsets/dsh-acp-load-session/`：session/load 対応パッチ・Spec・Node.js 契約テスト
- `patchsets/dsh-enough-summarizer/`：`dsh-enough` handoff summarizer のモデル固定（`summaryProvider`/`summaryModel`）およびフォールバック（`fallbackSummaryProvider`/`fallbackSummaryModel`）対応パッチ・Spec・Node.js 契約テスト。優先順位は「設定モデル → セッションモデル → フォールバックモデル」（プロバイダ・モデルはペア指定必須、片方のみは cross-provider 不整合防止のため無視）で、既存 settings UI / API 非公開のため `~/.dsh/enough/config.json`（またはプラグイン設定）に直接記述して利用します
- `patchsets/pstack-statechart-latest/`（`kind = "git"`）：`cursor/plugins/pstack` の `statechart` スキルの Lean ツールチェーンを最新安定版（Lean `v4.37.1`）へ更新するパッチ（上流テスト・実出力再生成済み `lean-corpus`・`harness/pstack/claude-code` 生成ミラーを含む。TLA+ は SANY `v1.8.0` 互換性維持のため `v1.7.4` 据え置き）・Spec・Node.js 契約テスト。検証手順はクリーンな隔離作業ツリーで `https://github.com/cursor/plugins.git` の pinned commit `3f7f415a493a0d5d42c8a178469f0146e8e7f6a1` をチェックアウトし、`patch-gate gate0 patchsets/pstack-statechart-latest/manifest.toml <repo_dir>` で pinned commit を確認したうえで `git -C <repo_dir> apply <abs_patch_path>` を適用し、`node patchsets/pstack-statechart-latest/tests/contract/0001_statechart_latest_stable_contract.mjs <repo_dir>` を実行します（`patch-gate check` 5引数版は Gate 0/3a/1/2 の非破壊検証でパッチは適用しません）。完了後または失敗時は `git -C <repo_dir> apply -R <abs_patch_path>` で非破壊にロールバックします

## 開発・検証

CI（`.github/workflows/ci.yml`）と同等のローカル検証コマンド（詳細は [AGENTS.md](AGENTS.md) を参照）:

```bash
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --verbose
```

## Standalone `npm_dir` Manifest Mode (v0.2.0+)

For installed npm packages (non-Git directories), `patch-gate` supports standalone `manifest.toml` execution:

```bash
patch-gate check --manifest patchsets/dsh-client-remote-connection/manifest.toml
```

In `kind = "npm_dir"` mode, `patch-gate` runs fail-closed:

1. **Gate 0**: Resolves `target_dir` (or `target_dir_fallback`) and verifies `package.json` exists and matches the required `pinned_sha256`.
2. **Gate 3a**: Verifies SHA-256 of every `contract_test` / `protected_file` listed in `spec_file` before touching the target directory.
3. **Gate 1**: Strictly applies `patch_file` (`git apply`), or confirms idempotency via reverse-check if already applied when `apply_patch = true` (`CONFLICT` exits `10`; `ALREADY_UPSTREAMED_CANDIDATE` exits `11` when `apply_patch = false`). If newly applied and `build_cmd` is configured, runs `build_cmd` with a timeout and automatically rolls back the patch (`git apply --reverse`) on build failure/timeout (`COMMAND_FAILED` exits `14`, or exits `2` fail-closed if rollback itself fails/times out leaving `target_dir` dirty).
4. **Gate 3b**: Executes each `contract_test` with `test_runner` (default `node`) passing the resolved package directory as `argv[1]` (`COMMAND_FAILED` exits `14`). If a newly applied patch fails a contract test, `patch-gate` rolls back via `git apply --reverse` (and runs `build_cmd` again if a build had run), failing closed with exit code `2` if rollback or post-rollback rebuild fails/times out.

## 機械可読サマリ出力（`--summary-json <path>`）

`gate0` / `check` / `gate1` / `gate2` / `gate3-hash` / `gate4` は任意の `--summary-json <path>` を受け付け、終了コードと同一の判定結果を 1 行 JSON で原子的に出力します（外部クレート依存ゼロ・Unix 権限 `0600`・symlink 出力先および symlink 親ディレクトリは事前検証で Fail-Closed 拒否）。

```json
{"schema_version":"1","gate":"check","status":"fail","exit_code":13,"outcome":"PROTECTED_FILE_MODIFIED","summary":"...","diag_path":".gate-artifacts/prepare-fix.md"}
```

- 早期エラー（終了コード `2`: 引数・manifest/spec 読込・Logger 初期化失敗等）でも、有効な `--summary-json` パスが指定されていれば `status: "error"`, `exit_code: 2` の JSON で既存ファイルを上書きします（前回の PASS 結果が stale として残るのを防ぎます）。
- ゲート本体実行後に summary 書き込みが失敗した場合は、元のゲート判定を stdout/stderr へ出力したうえで書き込みエラーを表示し、終了コード `2` で終了します。
- `diag_path` は `--diag-out <md_path>` が指定され、かつ**今回の実行で実際に診断ファイルが生成された場合**のみパス文字列を出力し、それ以外（PASS 時の前回ファイル残存を含む）は `null` になります。`--diag-out` / `--log-file` と `--summary-json` のパス衝突は実行前に拒否します。
- `summary` は 1024 文字上限で切り詰めます。

## 外部 Readiness / Acceptance フック最小契約（組み込み側ガイド）

`patch-gate` 本体は特定の監視・E2E ツールに依存せず、以下の環境変数読み取りや外部フック実行も実装していません（呼び出し側ラッパー・自社ハーネス向けの推奨プロトコル契約です）。アプリ固有の受け入れテスト・Readiness 検証を接続する場合は、以下の最小プロトコルで外部コマンドを差し込むことを推奨します。

- **入力（環境変数）**: `TARGET_DIR`（対象ディレクトリまたは切替先）、`TARGET_REF`（対象 SHA / バージョン）、`DIAG_DIR`（失敗時の証跡出力先）。
- **出力（終了コード）**: `0` = 合格、非 `0` またはタイムアウト超過 = 不合格（呼び出し側は昇格を中止または旧世代へロールバックし、`$DIAG_DIR` と stderr 末尾を診断バンドルへ添付）。
