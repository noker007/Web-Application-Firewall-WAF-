//! WebGuard IIS 实时拦截模块（ISAPI 过滤器）。
//!
//! 纯逻辑在 `rules`（跨平台、可测试）；ISAPI 入口在 `filter`（仅 Windows）。

pub mod rules;

#[cfg(windows)]
mod filter;
