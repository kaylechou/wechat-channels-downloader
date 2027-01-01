# 安全策略

## 报告漏洞

- 首选 GitHub 私密漏洞报告（Private vulnerability reporting）：
  在本仓库页面打开 **Security → Report a vulnerability**
  （https://github.com/kaylechou/wechat-channels-downloader/security/advisories/new ）。
  若该入口未启用或不可用，请改用下面的 Issues 方式，并只写
  「存在安全问题、请开启私密报告渠道」，**不要**在公开 Issue 里
  贴漏洞细节、证书私钥、账号信息或媒体地址。
- 一般问题与功能建议：GitHub Issues
  （https://github.com/kaylechou/wechat-channels-downloader/issues ）。

本项目不公布个人邮箱作为报告渠道；请勿向其它地址发送漏洞报告。

## 报告内容建议

- 受影响版本（界面标题/ `wcd version` 输出）与操作系统；
- 复现步骤与预期/实际行为；
- 脱敏后的诊断报告（应用内「导出诊断」，已脱敏）；
- 不要附带：本地 CA 私钥、微信账号/Cookie、真实媒体下载地址。

## 范围说明

本工具在本机生成根证书、仅对视频号域名做 MITM 捕获并设置系统
代理；与证书信任、系统代理还原、本地 API 鉴权、下载/解压路径
校验相关的问题都属于安全报告范围。平台条款与版权合规问题见
README「合规与风险」一节，不属于漏洞报告。

## 支持版本与响应预期

- 当前 0.1.0 尚未正式发版、真机未验；发版后只支持最新发布
  版本，旧版本不单独回补安全修复，请升级到最新版再报告
  是否仍存在。
- 个人项目、无专职安全团队，不承诺响应时限（无 SLA）；私密
  报告会按严重程度处理，修复随版本发布并在 CHANGELOG 标注。
  报告者请在修复发布前不要公开细节。

## 发布包真实性（签名现状，如实标注）

- 当前发布包**未做 Authenticode 签名**（Windows 可能弹
  SmartScreen）、Mac 包未做 Developer ID 签名/公证且因
  FFmpeg 哈希 pending-pin 暂不发布；规则/组件清单的 Ed25519
  发布公钥未钉，应用对未签名清单 fail-closed 拒绝。以上均
  为发版门禁，未完成前不宣称已签名/已公证。
- 下载后请核对 Release 附带的 SHA256SUMS.txt（与资产同页
  发布，哈希不一致不要运行）；只从本仓库 Releases 及
  README/发版说明明示的镜像获取，不要运行第三方转发的包。
- CI 供应链：Actions 固定 40 位 commit SHA、workflow 顶层
  只读权限（仅 release job 写）、Dependabot 每周检查；
  详见 ARCHITECTURE.md「CI / 供应链门禁」。
