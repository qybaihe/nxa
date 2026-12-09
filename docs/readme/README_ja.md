<div align="center">

[English](../../README.md) · [简体中文](README_zh.md) · [繁體中文](README_zh-TW.md) · **日本語** · [한국어](README_ko.md)

<br />

<img src="../assets/logo.png" alt="NXA Logo" width="88" />

# NXA: Network X-ray Anything

### **Capture → Vault → Critique。パケットログのコンテキスト溢れを過去のものに。**

AI コーディングエージェント向けに設計された **`721 KB` の純粋 Rust・C 依存ゼロ** のヘッドレスネットワーク解析・API 根本原因診断エンジン。<br />
`.har`・`.pcap`・`.pcapng` を直接解析し、**すべての機密情報（平文残存 `0` 件）** をセマンティック指紋へ置換したうえで、**16/16** のベンチマークで 316,824 トークンを **1,907 トークン（`99.40%` 削減）** に圧縮します。

</div>

---

> [!IMPORTANT]
> **ゼロリーク・完全ローカル保証：** NXA はテレメトリなしで 100% ローカル実行されます。JWT・Bearer/Basic/Digest ヘッダー・Cookie・API キー・機密 JSON/フォーム項目は `nxa-core` 内で出力前に完全マスクされます。

## クイックスタート

```sh
# ワンコマンドインストール (macOS / Linux)
curl -fsSL https://raw.githubusercontent.com/qybaihe/nxa/main/install.sh | sh
nxa doctor

# 根本原因診断 / Nxa-Pipe クエリ / 差分比較 / ローカルプロキシ取得 / SVG 生成
nxa critique capture.har
nxa query 'flows | failed | trace | top(10)' capture.har
nxa diff good.har bad.har
nxa capture --out trace.har --critique -- npm test
nxa draw capture.har --out waterfall.svg
```

## MCP 設定（4 ツール、`< 600` トークン）

```json
{
  "mcpServers": {
    "nxa": {
      "command": "nxa",
      "args": ["mcp"]
    }
  }
}
```

## ライセンス
MIT — 詳細は [`LICENSE`](../../LICENSE) を参照してください。
