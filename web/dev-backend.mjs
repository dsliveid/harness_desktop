/**
 * dev 态 `/healthz` 反代上游的解析逻辑（纯逻辑 + 零依赖，可被 `node --test` 直接穷举）。
 *
 * ## 为什么需要这层「解析」
 * baseline 的 `probeServer()` 用 `location.origin + '/healthz'` 探测（见 src/baseline/main.ts）：
 * prod 态 origin 就是后端，天然正确；**dev 态 origin 变成 `http://localhost:1420`**，
 * 探测打到 dev server 身上，只能由 dev server 反代到真后端。
 *
 * 旧实现把上游写死 `http://127.0.0.1:5611`，于是「壳连的是一台服务端（如 192.168.200.97:5611）、
 * dev 页探测的是另一台」——后端明明活着，界面却显示「服务端不可达（HTTP 502）」，
 * 把一个「反代打错上游」的配置问题伪装成「服务端挂了」的故障。本模块把上游改为
 * **跟随壳里真正保存的配对档案**，让「壳连哪台」= 「dev 页探测哪台」。
 *
 * ## 优先级（高 → 低）
 * 1. `--backend <url>` 命令行参数：用户显式指定，**非法即硬失败**（静默回落会制造新的误导，
 *    与 `--port` 既有的硬失败风格一致）；
 * 2. 壳的配对档案 `<config_dir>/harness_desktop/profile.json` 里的 `server_base_url`
 *    —— 即 `hd-host` 的 `bootstrap::resolve_base_url()` 用来连接的同一个值，
 *    「界面显示什么，客户端就真的连什么」的同源真值；
 * 3. `http://127.0.0.1:5611`：与 `hd-host` 的 `bootstrap::default_http_url()` 同源同端口。
 *
 * 档案缺失 / 解析失败 / 字段为空 / scheme 非法一律**降级到下一优先级并带一句原因**，
 * 绝不静默（dev 态优先保证可用，但要让开发者看得见"为什么没用档案"）。
 */

import { readFileSync } from 'node:fs'
import os from 'node:os'
import path from 'node:path'

/**
 * 默认后端基址。
 * 🔴 必须与 `crates/hd-host/src/bootstrap.rs::default_http_url()` 同值
 * （那里刻意用 `127.0.0.1` 而非 `localhost`，避免 Windows 上被解析成 ::1 而连不上）。
 */
export const DEFAULT_BACKEND_ORIGIN = 'http://127.0.0.1:5611'

/** 🔴 与 `crates/hd-host/src/profile.rs::PROFILE_FILE_NAME` 同值（跨进程契约，改名要两边同改） */
export const PROFILE_FILE_NAME = 'profile.json'

/** 🔴 与 `profile.rs::FileProfileStore::default_path()` 的目录段同值 */
export const PROFILE_DIR_NAME = 'harness_desktop'

/** `--backend` 参数的 flag 名 */
const BACKEND_FLAG = '--backend'

/**
 * `--backend` 取值非法（显式参数不降级、直接失败）。
 * 单独一个错误类型，便于 dev-server 精确 `process.exit(1)` 而不是吞掉。
 */
export class BackendArgError extends Error {
  constructor(message) {
    super(message)
    this.name = 'BackendArgError'
  }
}

/**
 * 归一成可拼接 `/healthz` 的 HTTP(S) 基址；非法返回 `null`（绝不会 throw）。
 *
 * 保留可能的 base path：服务端挂在反向代理的子路径下时，探针必须拼在子路径之后
 * （`http://host/harness/healthz`），只把尾部的斜杠去掉，其余 path 原样保留。
 * query / hash 一律丢弃：基址不该带它们，带上只会让 `/healthz` 拼出畸形 URL。
 */
function normalizeHttpOrigin(raw) {
  const trimmed = String(raw ?? '').trim()
  if (trimmed === '') return null
  let url
  try {
    url = new URL(trimmed)
  } catch {
    return null
  }
  // 只放行 http/https：`ws://` 是端侧 runner 的握手地址，拿来发 GET 只会得到无意义的报错
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return null
  if (!url.hostname) return null
  const basePath = url.pathname.replace(/\/+$/, '')
  return `${url.origin}${basePath}`
}

/**
 * 按平台约定推导配对档案路径；定位不到时返回 `null`（调用方降级并说明原因）。
 *
 * 与 Rust 侧 `dirs::config_dir()` 对齐：Windows = RoamingAppData（`%APPDATA%`），
 * macOS = `~/Library/Application Support`，Linux = `$XDG_CONFIG_HOME` 或 `~/.config`。
 *
 * 🔴 缺 `%APPDATA%` 时**不猜** `AppData\Local\Temp` 之类的拼接路径：猜错会读到一个
 * 巧合存在的旧档案，比明确"定位不到"更难排查。
 */
export function profileFilePath({ env = {}, platform = 'linux', homedir } = {}) {
  let configDir = null
  if (platform === 'win32') {
    const appData = (env.APPDATA ?? '').trim()
    configDir = appData === '' ? null : appData
  } else if (platform === 'darwin') {
    configDir = homedir ? path.join(homedir, 'Library', 'Application Support') : null
  } else {
    const xdg = (env.XDG_CONFIG_HOME ?? '').trim()
    configDir = xdg !== '' ? xdg : homedir ? path.join(homedir, '.config') : null
  }
  if (!configDir) return null
  return path.join(configDir, PROFILE_DIR_NAME, PROFILE_FILE_NAME)
}

/**
 * 从档案里读 `server_base_url`；任何异常都降级为「可用」以外的结论，绝不 throw。
 *
 * 返回 `{ baseUrl, note }`：
 * - `baseUrl !== null` → 可用，`note` 为 `null`；
 * - `baseUrl === null` → `note` 说明具体原因（供 warning 日志，别让开发者对着 127.0.0.1 猜）。
 */
export function readProfileBaseUrl(profilePath) {
  if (!profilePath) {
    return { baseUrl: null, note: '无法定位配对档案目录（缺 APPDATA / XDG_CONFIG_HOME）' }
  }

  let raw
  try {
    raw = readFileSync(profilePath, 'utf8')
  } catch (err) {
    // 文件不存在 = 从未配对过，是正常路径，不是错误
    if (err && err.code === 'ENOENT') {
      return { baseUrl: null, note: `未配对（${profilePath} 不存在）` }
    }
    return { baseUrl: null, note: `读取配对档案失败（${err.message}）` }
  }

  // 显式剥离 UTF-8 BOM：Windows 上记事本/PowerShell 重写会把 BOM 塞回头，
  // 而 JSON.parse 遇 BOM 直接抛 "Unexpected token '﻿'"，报错完全看不出是 BOM（实测踩过）
  const text = raw.charCodeAt(0) === 0xfeff ? raw.slice(1) : raw
  let parsed
  try {
    parsed = JSON.parse(text)
  } catch (err) {
    return { baseUrl: null, note: `配对档案不是合法 JSON（${err.message}）` }
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    // 顶层是数组也要判结构异常：否则会静默落到「缺 server_base_url」，掩盖真实畸形
    return { baseUrl: null, note: '配对档案结构异常（顶层不是对象）' }
  }

  const field = parsed.server_base_url ?? parsed.serverBaseUrl
  if (typeof field !== 'string' || field.trim() === '') {
    return { baseUrl: null, note: '配对档案没有 server_base_url（可能只写了 ws_url）' }
  }
  const origin = normalizeHttpOrigin(field)
  if (!origin) {
    return { baseUrl: null, note: `配对档案的 server_base_url 非法（${field}，只接受 http/https）` }
  }
  return { baseUrl: origin, note: null }
}

/**
 * 取 `--backend` 的原始取值（支持 `--backend <url>` 与 `--backend=<url>` 两种写法）。
 *
 * 返回 `{ present, raw }`：`present=false` 表示根本没有该参数。
 * `--backend` 存在但后面没跟值 → 直接抛（写错的命令行不该被当成"没传"）。
 */
function readBackendArg(argv = []) {
  const eqPrefix = `${BACKEND_FLAG}=`
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i]
    if (token === BACKEND_FLAG) {
      const value = argv[i + 1]
      if (value === undefined) {
        throw new BackendArgError(`${BACKEND_FLAG} 缺少取值（形如 ${BACKEND_FLAG} http://host:5611）`)
      }
      return { present: true, raw: value }
    }
    if (typeof token === 'string' && token.startsWith(eqPrefix)) {
      return { present: true, raw: token.slice(eqPrefix.length) }
    }
  }
  return { present: false, raw: '' }
}

/**
 * 解析当前应使用的反代上游。
 *
 * @param {object} [options]
 * @param {string[]} [options.argv] 命令行参数（默认 `process.argv`）
 * @param {string|null} [options.profilePath] 档案路径；`undefined` = 按平台自动推导，
 *        `null` = 显式声明"定位不到"（测试与异常环境用）
 * @param {object} [options.env] 环境变量（默认 `process.env`）
 * @param {string} [options.platform] 平台标识（默认 `process.platform`）
 * @param {string} [options.homedir] 家目录（默认 `os.homedir()`）
 * @returns {{origin: string, source: 'arg'|'profile'|'default', note: string|null}}
 * @throws {BackendArgError} `--backend` 存在但取值非法（显式意图必须被如实执行）
 */
export function resolveBackendOrigin(options = {}) {
  const {
    argv = process.argv,
    env = process.env,
    platform = process.platform,
    homedir = os.homedir(),
  } = options
  // `undefined` → 自动推导；`null` → 显式「定位不到」（不能用 ?? 把 null 吃掉）
  const profilePath =
    'profilePath' in options && options.profilePath !== undefined
      ? options.profilePath
      : profileFilePath({ env, platform, homedir })

  // ① 显式参数：非法即硬失败
  const arg = readBackendArg(argv)
  if (arg.present) {
    const origin = normalizeHttpOrigin(arg.raw)
    if (!origin) {
      throw new BackendArgError(
        `${BACKEND_FLAG} 取值非法：${JSON.stringify(arg.raw)}（只接受 http/https 基址，如 http://host:5611）`,
      )
    }
    return { origin, source: 'arg', note: null }
  }

  // ② 壳的配对档案：壳连的那台服务端
  const { baseUrl, note } = readProfileBaseUrl(profilePath)
  if (baseUrl) return { origin: baseUrl, source: 'profile', note: null }

  // ③ 兜底默认（与 hd-host 同源），并把降级原因带出去
  return { origin: DEFAULT_BACKEND_ORIGIN, source: 'default', note }
}
