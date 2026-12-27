# 米家设备 · 原生仪器台（mihome-gpui）

一个用 **Rust + GPUI Kit** 写的 Windows 原生米家设备桌面客户端：登录小米账号，在本机查看并控制充电站、计量插座、手环健康与 10 号 Ultra 充电器。账号与设备请求由本机直连小米账号、MIoT 与健康服务；公开设备规格、产品素材另有查询端点，BLE 充电器也可走本机蓝牙或本地服务。

> 本项目与小米 / 米家官方无关，仅使用账号自身权限访问自己的数据。仓库不包含任何真实账号会话、设备 DID 或真实健康数据截图。

![GPUI 总览（演示数据）](src-gpui/screens/overview.png)

> 截图使用内置演示数据，界面明确标注「演示模式」。真实账号的设备名、账号 ID、DID 与健康读数不会出现在仓库或 Release 中。

## 下载

本 fork 的安全修复不包含在上游原有 v0.4.0 安装包中；请从本 fork 源码构建或使用本 fork 验证后的构建产物。

上游原版：前往 [Releases](https://github.com/qingkong9579/mihome-app/releases/latest) 下载 **v0.4.0 Windows x64** 预编译包：

| 资产 | 说明 |
| --- | --- |
| `mihome-gpui-0.4.0-win64.zip` | 原生 GPUI 版。解压后运行 `mihome-gpui.exe`；请保持 `assets` 目录与 exe 同级（界面图片从该目录读取）。 |
| `SHA256SUMS.txt` | 压缩包的 SHA-256 校验值。 |

系统要求：Windows 10/11 x64。不依赖 WebView2。若系统开启 125% 等缩放，窗口与位图素材会按 DPI 自动缩放。

## 功能

- **登录**：扫码登录（真实小米账号端点二维码 + 可取消的长轮询）、账号密码 + 短信 / 邮箱验证码（支持重发、回车提交）；关闭自动恢复登录不会删除已保存会话；退出登录带二次确认。
- **总览**：五格概况带（站 + 插座功率 / 设备在线 / 充电站 / 手环今日 / 插座）+ 可点击设备栏（充电站 / 插座 / 手环 / 充电器）+ 功率分配 + 功率曲线 + 手环 / 插座 / 状态摘要栏；点击设备栏切换到对应设备聚焦视图。
- **设备页**：真实设备列表（可滚动）+ 详情面板（类型、位置、固件、数据来源、当前读数），可跳转能源 / 健康 / 设备页。
- **健康页**：今日步数 / 最近心率 / 睡眠 / 体重四格指标，7 / 30 / 90 天范围切换，步数 / 心率 / 睡眠 / 体重 2×2 图表与区间统计；无记录时显示具体空态。
- **能源页**：充电站功率分配 + 功率曲线 + 插座卡 + 10 号 Ultra 充电器卡。充电器未连接或不可用时读数显示 `—`，不伪造 0 W。
- **充电站**：四口开关 / 在输出状态 / 功率 / 电压电流 / 协议、充电场景（AI / 单口 / 均衡 / 自定义）。充电站离线、数据未加载或上一次写入仍在回读时对应控件禁用并置灰。
- **插座**：功率 / 电压 / 电流 / 累计电量 / 开关。兼容 `2.1` 与 `7.1` 的固件差异，有负载时按通电处理；开关状态以设备回读为准。插座 DID 从当前账号设备列表解析，不硬编码。
- **电量监控自动刷新**：真实会话默认每 5 秒只重读充电站与插座，可在设置页选择 关 / 3 / 5 / 10 / 30 秒；顶栏徽标可点击立即刷新，状态圆点区分正常 / 请求中 / 失败。
- **功率曲线**：充电站与插座两边都有云端近 30 分钟历史（每分钟一格）时才显示「云端历史」；否则整张主图回退本机采样并明确标注为「本机采样」，时间标签使用采样序号。支持悬停游标与读数浮层。
- **智慧屏设置**：充电站卡底部「调整 ›」打开，可改熄屏时间、屏幕保护开关 / 时间 / 样式、轮播间隔与画面（至少 2 个）、功率界面主题、10 档亮度、蜂鸣器。写入后等待并回读，以设备回读值为准；写入期间提示稍候并禁用控件。
- **设置与会话**：Mica 云母开关（立即生效；`MIHOME_GPUI_NO_MICA=1` 或系统不支持时自动禁用并说明）、自动恢复登录、记住会话 / DPAPI 加密（真实会话下立即应用到当前 `session.json`，界面显示真实文件状态）、自动刷新间隔、退出登录、关于与数据目录。
- **紧凑布局**：窗口默认 1440×900，最小 1000×680；宽度 < 1220 或高度 < 760 自动切换紧凑布局。
- **窗口置顶**：标题栏图钉调用 `SetWindowPos` 真实切换置顶状态。

## 运行与从源码构建

需要 Rust stable（MSVC 工具链，实测 1.95+）与 Windows SDK。

```powershell
# 开发构建 + 运行
.\src-gpui\run.ps1

# 或手动构建（产物：target\debug\mihome-gpui.exe / target\release\mihome-gpui.exe）
$env:PATH = "$env:USERPROFILE\.cargo\bin;$env:PATH"
$env:CARGO_TARGET_DIR = (Join-Path (Get-Location) 'target')
cargo build --manifest-path src-gpui\Cargo.toml
cargo build --release --manifest-path src-gpui\Cargo.toml
cargo test  --manifest-path src-gpui\Cargo.toml
cargo test --lib

# 重新生成演示截图（无头 driver，不接触真实账号）
.\src-gpui\shots.ps1
```

首次构建需要编译协议层与 GPUI 依赖树，耗时约数分钟；之后增量构建很快。发布时请把仓库的 `assets\brand` 放在 exe 同级的 `assets\brand`（Release zip 已包含）。

## 数据与隐私

| 内容 | 位置 |
| --- | --- |
| 设置 | `%LOCALAPPDATA%\mihome-app\settings.json` |
| 会话（可 DPAPI 加密） | `%LOCALAPPDATA%\mihome-app\session.json` |
| 设备标识 | `%LOCALAPPDATA%\mihome-app\device_id.txt` |
| 二维码临时图 | 同数据目录下 `gpui-qr-*.png` |

数据目录按以下顺序取第一个可写位置：`MIHOME_DATA_DIR`（显式指定）→ `%LOCALAPPDATA%\mihome-app` → `%TEMP%\mihome-app` → exe 旁 `data\`。这些文件均已列入 `.gitignore`，不会进入仓库；清除本机数据可在设置中操作，或手动删除 `%LOCALAPPDATA%\mihome-app`（会同时退出登录）。

- 会话默认用当前 Windows 用户的 DPAPI 加密后再落盘；加密失败会报错且不写入明文，旧的明文会话会被移除，既有密文会话保留。默认加密开启时，旧明文会话会在读取时尝试安全迁移。仅用户明确关闭加密时才允许明文保存。
- 登录、换票、健康接口的携带凭据请求校验 HTTPS 和受信任的小米域名；每次跳转都重新校验目的地。调试输出仅保留状态、数量等非凭据元数据，不输出 Cookie、Token、登录响应或带签名的 URL。
- 程序不保存明文密码；登录凭据只在本机使用。本客户端为非官方项目，登录频繁触发风控时请稍后再试。

## 项目结构

```
Cargo.toml / Cargo.lock   协议层根库 mihome_app（rlib，不提供旧版网页客户端）
src/                      Rust 协议库：登录 / 设备 / 充电站 / 插座 / 健康 / BLE / 存储
  auth.rs ble.rs charger.rs dpapi.rs health.rs lib.rs settings.rs spec.rs station.rs store.rs
assets/brand/             产品图与品牌素材（GPUI 运行时从 exe 上级目录的 assets/brand 读取）
icons/                    Windows exe 图标
src-gpui/                 GPUI 原生版（独立 Cargo 包，依赖根库 mihome_app）
  main.rs                 GPUI 入口 / 窗口选项 / Mica 启动选择
  model.rs                快照模型、演示数据、状态、写操作门控与单元测试
  backend.rs              后台命令线程、数据解析、写入、设置与会话策略
  ui.rs pages.rs          总览 / 设备 / 健康 / 能源 / 设置 / 登录 / 智慧屏面板
  charts.rs icons.rs theme.rs
  screens/                演示模式截图（由 shots.ps1 无头生成）
  shots.ps1 run.ps1 capture.ps1
  README.md               详细实现、验证与已知限制
examples/                 协议层无界面探测示例
CHANGELOG.md              版本变更
LICENSE                   MIT
```

## 设备机型对照

| 设备 | model | 通道 | 页面 |
| --- | --- | --- | --- |
| 酷态科 10 号超级电能充 Ultra | `njcuk.fitting.ad1204` | 蓝牙（原生 BLE） | 充电器 |
| 酷态科桌面充电站显示屏 | `njcuk.enstor.ap01` | WiFi（云端 MIoT） | 充电站 |
| 禹泰电工智能插座计量版 | `yutai.plug.fsov8w` | WiFi（云端 MIoT） | 插座 |
| 小米手环 10 Pro | `miwear.watch.p67tc` | 云端（miothealth / zi4） | 手环 |

机型分流看 model 前缀：`njcuk.enstor.*` 是充电站，`njcuk.fitting.*` 是充电器；两者品牌前缀相同，只看名称会认错。

## 说明

- 本项目是**非官方客户端**，只使用账号自身权限访问自己的数据；请勿用于批量、自动化登录他人账号。
- 详细实现、验证记录与已知限制见 [src-gpui/README.md](src-gpui/README.md)，版本变更见 [CHANGELOG.md](CHANGELOG.md)。
