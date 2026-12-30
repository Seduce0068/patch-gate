---
type: Playbook
title: "AGENTS.md for patch-gate"
description: "patch-gate 固有の制約、検証手順、およびグローバル規約との差分。"
tags:
  - agents
  - patch-gate
  - rust
generated:
  by: gemini
  at: "2026-12-18T02:20:00+09:00"
---

## プロジェクト概要

上流ソース更新時のサイレントリセットを防ぎ、Gate 0〜4（上流完全性・厳格適用・監視シンボル接触・保護ファイル改ざん防止・Atomic 昇格＆ロールバック）を Fail-Closed で検証する依存クレートゼロの Rust 製 CLI。

## グローバル設定との関係

- 共通規約はグローバル `~/.agents/AGENTS.md` を継承する。
- 本ファイルは本リポジトリ固有の差分と検証手順だけを記述する。
- 本ファイルとグローバル規約が矛盾する場合は、本ファイルの記述を優先する。

## プロジェクト固有の制約

- **外部クレート依存ゼロ**: `Cargo.toml` の `[dependencies]` を空のまま維持する（FIPS 180-4 SHA-256 は `src/lib.rs` に内蔵）。
- **Unsafe 禁止**: `Cargo.toml` の `[lints.rust] unsafe_code = "forbid"` を維持する。
- **Fail-Closed 契約**: 終了コード（`0`, `2`, `10`〜`19`）の意味、未知キー拒否、40 文字 SHA ピン検証、`git apply --check` の厳格適用（緩和オプションなし）を弱めない。
- **同梱 Patchset 整合性**: `patchsets/*/tests/contract/*` や保護対象ファイルを変更した場合は、対応する `patchsets/*/specs/*.spec` の SHA-256 を更新し、`gate3-hash` と `node --check` の両方を必ず通す。
- **ビルド領域衛生**: 共有・一時環境でテストする場合は `CARGO_TARGET_DIR=/tmp/...` を使用し、完了後に削除する。

## 検証

ローカル検証は `.github/workflows/ci.yml` と同一のゲートで実行する:

```bash
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --verbose
```

同梱 Patchset の契約テストハッシュおよび構文検証:

```bash
cargo build --locked --quiet
for spec in patchsets/*/specs/*.spec; do
  spec_dir="$(dirname "$spec")"
  while IFS= read -r line; do
    case "$line" in
      contract_test=*|protected_file=*)
        val="${line#*=}"
        val="${val#\"}"
        val="${val%\"}"
        ./target/debug/patch-gate gate3-hash "${spec_dir}/${val%:*}" "${val##*:}"
        case "$line" in
          contract_test=*) node --check "${spec_dir}/${val%:*}" ;;
        esac
        ;;
    esac
  done < "$spec"
done
```

CI は `.github/workflows/ci.yml`（Rust ゲート + Patchset ハッシュ検証）、`.github/workflows/repo-hygiene.yml`（軽量衛生ゲート）、`.github/workflows/security-gates.yml`（セキュリティ・PII ゲート）および `.github/workflows/secret-scan.yml`（必須チェック `secret-scan / betterleaks` 維持のため `secret-gates.yml` へ SHA ピン委譲）で実行される。
