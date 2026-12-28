# FSL Formal Specification (`specs/fsl/`)

`patch-gate` の Git モード（Gate 0〜4 Fail-Closed パイプラインおよび Gate 4 原子的昇格・自動ロールバック）と
standalone `npm_dir` モード（適用・ビルド・契約テスト・reverse-patch ロールバック・dirty エラー処理）の契約を
[FSL](https://gitlab.com/fsl-lang/fsl) (`fslc 5.5.0`) で形式化した仕様です。
Rust 実装および `Cargo.toml` / `Cargo.lock` は外部依存ゼロのまま変更しません。

## ファイル一覧

| ファイル | 対象実装 | 検証内容 |
| :--- | :--- | :--- |
| `patch_gate_pipeline.fsl` | `src/lib.rs` (`run_spec_check`, `gate4_atomic_promote`), `README.md` | Git モードの Gate 0/3a/1/2/4 順序・終了コード・ロールバック・flock ロック解放 |
| `npm_dir_pipeline.fsl` | `src/lib.rs` (`run_npm_dir_manifest_check_with_timeout`), `README.md` | `npm_dir` モードの Gate 0/3a/1/build/3b 遷移・べき等継続・reverse-patch ロールバック・dirty 終了コード `2` |

## ローカル検証コマンド

```bash
for f in specs/fsl/*.fsl; do
  fslc check "$f"
  fslc verify --depth 8 --vacuity error "$f"
  fslc verify --engine induction "$f"
  fslc mutate "$f"
done
```
