/*
 * po0 防火墙自动加白 · Egern 原生脚本
 *
 * Egern 的脚本运行模型与 Surge 系不同：入口是 `export default async function(ctx)`，
 * 且没有 $httpClient/$persistentStore/$notification/$done 等全局，只能用 ctx.* API。
 * 因此 Egern 不复用共享脚本 scripts/po0-firewall-whitelist.js，而是本独立文件。
 * 两者业务逻辑保持一致——改动加白/槽位/通知策略时请同步修改两份。
 *
 * 行为：POST https://<官方IP>/api/firewall/<token>/add[?slot=N]，把本机当前
 *   出口 IP 加白。token 走 URL 路径；服务端对已在白名单的 IP 幂等；写满 5 个后按
 *   写入时间 FIFO 淘汰（带 slot 的行永不淘汰）。token 来自模块参数 tokens
 *   （ctx.env.tokens），可带 @槽位 后缀（pgnfw_xxx@0）钉固定坑位。
 *   主端点 IP 来自模块参数 api_ip（ctx.env.api_ip），默认内置官方主端点；
 *   模块的第一条直连规则与本脚本共用同一参数，用户改一处两处同步。
 *   旧官方 IP 保留为备用端点，重试时轮换。api_ip 缺失或不是合法 IPv4
 *   时回退内置主端点，保证旧版模块配置（无此参数）照常运行。
 * 加白粒度为 C 段（/24）：服务端把 whitelist 条目和 currentIp 归一化成
 *   x.x.x.0/24 回显，同段换 IP 不产生新写入；匹配用 sameC24() 兼容混杂格式。
 */

// 主端点在前；每次重试按顺序轮换端点。两个 IP 都须在模块里配 DIRECT 规则，否则会把代理节点 IP 加白
const DEFAULT_API_IP = "43.142.1.200";
const FALLBACK_API_IP = "124.221.69.228";

// 解析模块参数 api_ip 生成端点列表：主端点在前、旧官方 IP 备用在后，
// 每次重试按顺序轮换。api_ip 只接受裸 IPv4（容忍误填的 https:// 前缀与
// 尾部斜杠）；缺失或非法一律回退内置主端点，旧配置行为与上游一致。
// 两个 IP 都须在模块里配 DIRECT 规则，否则会把代理节点 IP 加白。
function resolveApiBases(raw) {
  let ip = String(raw || "").trim();
  ip = ip.replace(/^https?:\/\//i, "").replace(/\/+$/, "");
  const parts = ip.split(".");
  const valid =
    parts.length === 4 &&
    parts.every(function (p) {
      return /^\d{1,3}$/.test(p) && Number(p) <= 255;
    });
  const primary = valid ? ip : DEFAULT_API_IP;
  const ips = primary === FALLBACK_API_IP ? [primary] : [primary, FALLBACK_API_IP];
  return ips.map(function (x) {
    return "https://" + x + "/api/firewall/";
  });
}
const STORE_PREFIX = "po0_fw_";
const HIST_WINDOW_MS = 24 * 3600 * 1000; // 📶 标记的记账窗口

// tokens 分隔符兼容 , ， | ; 、 空白；每段可带 @槽位 后缀
function parseTokens(raw) {
  let str = String(raw || "").trim();
  if (/^["'].*["']$/.test(str)) str = str.slice(1, -1).trim();
  return str
    .split(/[,，|;、\s]+/)
    .map(function (s) {
      return s.trim();
    })
    .filter(function (s) {
      return s.indexOf("pgnfw_") === 0;
    })
    .map(function (s) {
      const at = s.indexOf("@");
      if (at === -1) return { token: s, slot: null, invalidError: null };
      const tok = s.slice(0, at);
      const slotRaw = s.slice(at + 1);
      if (!/^\d+$/.test(slotRaw)) {
        return {
          token: tok,
          slot: null,
          invalidError: "槽位号 '@" + slotRaw + "' 无效（须为数字，如 @0）",
        };
      }
      return { token: tok, slot: parseInt(slotRaw, 10), invalidError: null };
    })
    .filter(function (item) {
      if (/[^\x20-\x7E]/.test(item.token)) return false;
      if (!/^pgnfw_[A-Za-z0-9_-]+$/.test(item.token) && !item.invalidError) {
        item.invalidError = "token 含非法字符";
      }
      return true;
    });
}

// WiFi 有 ssid 视为非蜂窝；否则若有蜂窝载波/制式则视为蜂窝（仅用于 📶 标记）
function onCellular(ctx) {
  try {
    const d = ctx.device || {};
    const onWifi = !!(d.wifi && d.wifi.ssid);
    const hasCell = !!(d.cellular && (d.cellular.carrier || d.cellular.radio));
    return !onWifi && hasCell;
  } catch (e) {
    return false;
  }
}

function readHistory(ctx, key) {
  let h;
  try {
    h = ctx.storage.getJSON(key) || [];
  } catch (e) {
    h = [];
  }
  if (!Array.isArray(h)) h = [];
  const cutoff = Date.now() - HIST_WINDOW_MS;
  return h.filter(function (e) {
    return e && e.ts > cutoff;
  });
}

function sleep(ms) {
  return new Promise(function (resolve) {
    setTimeout(resolve, ms);
  });
}

// po0 API 偶发瞬时异常：返回裸 400（body 仅 "Error"）/ 5xx，几秒后同一
// token 即成功。请求幂等，重试安全。规范 JSON 错误（如 token 无效）不重试。
const HTTP_RETRY = 3;
const HTTP_RETRY_DELAY_MS = 1500;

function isRetryableServerError(status, text) {
  if (!status) return false;
  if (status >= 500 || status === 429) return true;
  if (status >= 200 && status < 300) return false;
  if (status === 403) return false; // 槽位冲突，重试无意义
  try {
    JSON.parse(text);
    return false; // 规范 JSON 错误 = 确定性失败
  } catch (e) {
    return true; // 非 JSON body（如裸 "Error"）= 服务端瞬时异常
  }
}

// ⚠️ Egern 的 ctx.http 在非 2xx 响应时会直接 throw（如
// "HTTP error! status: 403, body: ..."），不会把 resp 交回来。
// 必须从 error message 里把 status/body 解析出来，走统一处理，
// 否则 403 槽位冲突分支永远走不到，只会弹裸的 HTTP error。
async function httpOnce(ctx, url, method) {
  let text = "";
  let status = 0;
  try {
    const resp =
      method === "GET"
        ? await ctx.http.get(url, { timeout: 15000 })
        : await ctx.http.post(url, {
            headers: { "Content-Type": "application/json" },
            body: "",
            timeout: 15000,
          });
    status = resp.status;
    try {
      text = await resp.text();
    } catch (e) {}
  } catch (e) {
    const msg = String((e && e.message) || e);
    const m = msg.match(/status:\s*(\d{3})(?:\s*,\s*body:\s*([\s\S]*))?/i);
    if (m) {
      status = parseInt(m[1], 10);
      text = m[2] !== undefined ? m[2] : "";
    } else {
      // 真网络层失败（超时/握手失败/被拦截），没有 HTTP status
      return { netError: msg || "网络请求失败（超时 / 握手失败 / 被拦截）" };
    }
  }
  return { status: status, text: text };
}

// 带重试的单次 API 请求：每次重试按顺序轮换主/备端点
async function requestWithRetry(ctx, method, path, apiBases, attempts) {
  let r = null;
  let exhausted = false;
  for (let attempt = 1; attempt <= attempts; attempt++) {
    r = await httpOnce(ctx, apiBases[(attempt - 1) % apiBases.length] + path, method);
    if (!r.netError && !isRetryableServerError(r.status, r.text)) break;
    if (attempt < attempts) await sleep(HTTP_RETRY_DELAY_MS * attempt);
    else exhausted = true;
  }
  return { r: r, exhausted: exhausted, attempts: attempts };
}

// 解析 API 响应为统一结果；isWrite 时 403 才是槽位冲突
function parseApiResult(res, isWrite) {
  const r = res.r;
  if (r.netError) return { error: r.netError + "（已重试 " + res.attempts + " 次）" };
  const status = r.status;
  const text = r.text;
  let data = null;
  try {
    data = JSON.parse(text);
  } catch (e) {}
  // 带槽位写入且本机 IP 已占用别的槽位 → 服务端 403 冲突，需去 UI 删旧槽位
  if (isWrite && status === 403) {
    return {
      error: "槽位冲突：本机 IP 已在其它槽位，请先去 UI 删除",
      conflict: true,
      currentIp: data && data.currentIp,
    };
  }
  let errStatus = status && (status < 200 || status >= 300) ? status : 0;
  if (!errStatus && data && typeof data.code === "number" && data.code >= 400) {
    errStatus = data.code;
  }
  if (errStatus) {
    const msg =
      (data && (data.message || data.error)) ||
      String(text || "").trim().slice(0, 80) ||
      "请求被拒绝";
    const retrySuffix = res.exhausted ? "（已重试 " + res.attempts + " 次）" : "";
    return { error: "HTTP " + errStatus + ": " + msg + retrySuffix };
  }
  if (!data || typeof data !== "object") {
    return { error: "响应异常: " + String(text).slice(0, 80) };
  }
  // 服务端按 C 段（/24）加白，whitelist 与 currentIp 都可能是 x.x.x.0/24
  // whitelist 元素为 {ip, slot} 对象：记下 ip→slot 再摊平成 IP 数组
  const raw = Array.isArray(data.whitelist) ? data.whitelist : [];
  data.slotOf = {};
  raw.forEach(function (e) {
    if (e && typeof e === "object" && e.slot !== null && e.slot !== undefined) {
      data.slotOf[e.ip] = e.slot;
    }
  });
  data.whitelist = raw.map(function (e) {
    return e && typeof e === "object" ? e.ip : e;
  });
  data.applied =
    data.enabled === true &&
    data.whitelist.some(function (ip) {
      return sameC24(ip, data.currentIp);
    });
  return data;
}

// 先只读检查（GET，不带 /add）、缺失才写（POST /add），与 po0clash 一致：
// 已加白且槽位符合（或未指定槽位）时不发写入；防火墙未启用也不写。
// 检查请求本身失败时仍走写入路径兜底，保证旧行为不被检查环节拖垮。
async function apiCall(ctx, token, slot, apiBases) {
  const basePath = encodeURIComponent(token);
  const check = parseApiResult(
    await requestWithRetry(ctx, "GET", basePath, apiBases, 2),
    false
  );
  if (!check.error) {
    if (check.enabled === false) return check;
    if (check.applied) {
      const wantSlot = slot !== null && slot !== undefined && slot !== "";
      if (!wantSlot) return check;
      const pinned = check.whitelist.some(function (ip) {
        return sameC24(ip, check.currentIp) && check.slotOf[ip] !== undefined;
      });
      if (pinned) return check;
      // 已在名单但只是流动坑位，继续写入把 IP 钉到指定槽位。
      // 若已在任一固定槽位（同 token 多人同 Wi-Fi 时可能不是自己
      // 的槽位）即视为达标：固定坑效果相同，强行改槽只会 403。
    }
  }
  let path = basePath + "/add";
  if (slot !== null && slot !== undefined && slot !== "") {
    path += "?slot=" + encodeURIComponent(slot);
  }
  return parseApiResult(
    await requestWithRetry(ctx, "POST", path, apiBases, HTTP_RETRY),
    true
  );
}

// 任一侧为 /24 段时按前三段比较，两侧均为精确 IP 时要求全等
function sameC24(a, b) {
  if (!a || !b) return false;
  a = String(a);
  b = String(b);
  if (a === b) return true;
  if (a.slice(-3) !== "/24" && b.slice(-3) !== "/24") return false;
  const pa = a.replace("/24", "").split(".");
  const pb = b.replace("/24", "").split(".");
  return (
    pa.length === 4 && pb.length === 4 && pa[0] === pb[0] && pa[1] === pb[1] && pa[2] === pb[2]
  );
}

async function ensure(ctx, item, index, cellular, apiBases) {
  const kvState = STORE_PREFIX + index;
  const kvHist = STORE_PREFIX + "hist_" + index;
  if (item.invalidError) {
    return { kvState: kvState, kvHist: kvHist, slot: item.slot, st: { error: item.invalidError } };
  }
  const st = await apiCall(ctx, item.token, item.slot, apiBases);
  if (st.applied) {
    const hist = readHistory(ctx, kvHist);
    const last = hist.length ? hist[hist.length - 1] : null;
    if (!last || last.ip !== st.currentIp) {
      hist.push({ ip: st.currentIp, src: cellular ? "cell" : "fixed", ts: Date.now() });
      try {
        ctx.storage.setJSON(kvHist, hist.slice(-10));
      } catch (e) {}
    }
  }
  return { kvState: kvState, kvHist: kvHist, slot: item.slot, st: st };
}

function isCellIpInHistory(hist, ip) {
  for (let i = 0; i < hist.length; i++) {
    if (hist[i].src === "cell" && sameC24(hist[i].ip, ip)) return true;
  }
  return false;
}

// 每 token 一行：不含 token，只含白名单/坑位信息；钉住的槽位标 📌，蜂窝加的 IP 标 📶
function describe(ctx, index, c) {
  const st = c.st;
  const pin = c.slot !== null && c.slot !== undefined && c.slot !== "" ? " 📌" + c.slot : "";
  const head = "#" + (index + 1) + pin + " ";
  if (st.error) return head + "❌ " + st.error;
  if (st.enabled === false) return head + "⚠️ 防火墙未启用";
  const limit = st.limit || 5;
  const list = Array.isArray(st.whitelist) ? st.whitelist : [];
  if (!st.applied) return head + "❌ 加白未生效 " + list.length + "/" + limit;

  const hist = readHistory(ctx, c.kvHist);
  const slotOf = st.slotOf || {};
  const ips = list
    .map(function (ip) {
      const slotTag = slotOf[ip] !== undefined ? " 📌" + slotOf[ip] : "";
      const cellTag = isCellIpInHistory(hist, ip) ? " 📶" : "";
      return ip + slotTag + cellTag + (sameC24(ip, st.currentIp) ? " ←" : "");
    })
    .join("\n    ");
  return head + "✅ " + list.length + "/" + limit + "\n    " + ips;
}

export default async function (ctx) {
  // 防重入：30 秒巡检下，网络全挂时一轮重试最坏可跑约 80 秒，
  // 上一轮未结束就跳过本轮，避免多实例重叠重复请求/通知。
  // 锁带 90 秒过期，脚本被超时杀掉也不会把后续巡检永久锁死。
  const lockKey = STORE_PREFIX + "lock";
  const lockNow = Date.now();
  try {
    const prev = Number(ctx.storage.get(lockKey));
    if (prev && lockNow >= prev && lockNow - prev < 90000) return;
    ctx.storage.set(lockKey, String(lockNow));
  } catch (e) {}
  try {
    const tokens = parseTokens(ctx.env && ctx.env.tokens);
    if (tokens.length === 0) {
      ctx.notify({
        title: "po0 防火墙加白",
        subtitle: "未配置 token",
        body: "模块参数 tokens 填入 pgnfw_ token，多个用英文逗号分割",
      });
      return;
    }

    const cellular = onCellular(ctx);
    const apiBases = resolveApiBases(ctx.env && ctx.env.api_ip);
    const results = await Promise.all(
      tokens.map(function (t, i) {
        return ensure(ctx, t, i, cellular, apiBases);
      })
    );

    let okCount = 0;
    let exitIp = "?";
    let changed = false;
    const lines = [];
    for (let i = 0; i < results.length; i++) {
      const st = results[i].st;
      if (st.applied) okCount++;
      if (st.currentIp) exitIp = st.currentIp;
      lines.push(describe(ctx, i, results[i]));

      const slotKey =
        results[i].slot !== null && results[i].slot !== undefined ? String(results[i].slot) : "-";
      const state = (st.currentIp || "?") + "|" + (st.applied ? "1" : "0") + "|" + slotKey;
      try {
        if (ctx.storage.get(results[i].kvState) !== state) {
          ctx.storage.set(results[i].kvState, state);
          changed = true;
        }
      } catch (e) {
        changed = true;
      }
    }

    const allOk = okCount === results.length;
    const title =
      "po0 加白 " + okCount + "/" + results.length + " · 出口 " + exitIp + (cellular ? " 📶" : "");
    // 成功态仅在出口 IP / 加白状态 / 槽位变化时通知；失败或未生效每次必弹，防止错误被静默吞掉
    if (changed || !allOk) {
      ctx.notify({ title: "po0 防火墙加白", subtitle: title, body: lines.join("\n") });
    }
  } catch (e) {
    const msg = String((e && e.message) || e);
    ctx.notify({ title: "po0 防火墙加白", subtitle: "脚本异常", body: msg });
  } finally {
    try {
      if (ctx.storage.get(lockKey) === String(lockNow)) ctx.storage.set(lockKey, "");
    } catch (e) {}
  }
}
