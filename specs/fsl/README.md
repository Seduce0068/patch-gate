# FSL Formal Specification (`specs/fsl/`)

`patch-gate` の Gate 0〜4 Fail-Closed パイプラインおよび
Gate 4 原子的昇格・自動ロールバック契約を
[FSL](https://gitlab.com/fsl-lang/fsl) (`fslc 5.5.0`) で形式化した仕様です。
Rust 実装および `Cargo.toml` / `Cargo.lock` は外部依存ゼロのまま変更しません。

## ファイル一覧

| ファイル | 対象実装 | 検証内容 |
| :--- | :--- | :--- |
| `patch_gate_pipeline.fsl` | `src/lib.rs`, `README.md` | Gate 0/3a/1/2/4 順序・終了コード・ロールバック・ロック解放 |

## ローカル検証コマンド

```bash
fslc check specs/fsl/patch_gate_pipeline.fsl
fslc verify --depth 8 --vacuity error specs/fsl/patch_gate_pipeline.fsl
fslc verify --engine induction specs/fsl/patch_gate_pipeline.fsl
fslc mutate specs/fsl/patch_gate_pipeline.fsl
```
