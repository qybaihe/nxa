<div align="center">

[English](../../README.md) · [简体中文](README_zh.md) · [繁體中文](README_zh-TW.md) · [日本語](README_ja.md) · **한국어**

<br />

<img src="../assets/logo.png" alt="NXA Logo" width="88" />

# NXA: Network X-ray Anything

### **Capture → Vault → Critique. 패킷 로그 범람을 끝내세요.**

AI 코딩 에이전트를 위해 설계된 **`721 KB` 순수 Rust · C 의존성 0** 헤드리스 네트워크 포렌식 및 API 근본 원인 분석 엔진입니다.<br />
`.har`, `.pcap`, `.pcapng`를 직접 파싱하여 **100% 시크릿(평문 잔존 `0`건)** 을 시맨틱 지문으로 마스킹하고, **16/16** 벤치마크에서 316,824 토큰을 **1,907 토큰(`99.40%` 절감)** 으로 압축합니다.

</div>

---

> [!IMPORTANT]
> **제로 리크 & 100% 로컬 보장:** NXA는 텔레메트리 없이 완전히 로컬에서 실행됩니다. 모든 JWT, Authorization 헤더, Cookie, API 키, 민감 JSON/폼 필드는 출력 전 `nxa-core` 내부에서 즉시 마스킹됩니다.

## 빠른 시작

```sh
# 원커맨드 설치 (macOS / Linux)
curl -fsSL https://raw.githubusercontent.com/qybaihe/nxa/main/install.sh | sh
nxa doctor

# 근본 원인 진단 / Nxa-Pipe 쿼리 / 정상·오류 캡처 비교 / 프록시 캡처 / SVG 생성
nxa critique capture.har
nxa query 'flows | failed | trace | top(10)' capture.har
nxa diff good.har bad.har
nxa capture --out trace.har --critique -- npm test
nxa draw capture.har --out waterfall.svg
```

## MCP 설정 (4개 도구, `< 600` 토큰)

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

## 라이선스
MIT — 자세한 내용은 [`LICENSE`](../../LICENSE)를 참고하세요.
