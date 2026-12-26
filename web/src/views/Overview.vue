<script setup lang="ts">
import { computed, inject, onMounted, ref } from 'vue'
import { api } from '../api'

const data = ref<any>(null)
const err = ref('')
const loading = ref(true)
const toast = inject<(m: string, e?: boolean) => void>('toast')!

onMounted(async () => {
  try {
    data.value = await api.overview()
  } catch (e: any) {
    err.value = e.message
  } finally {
    loading.value = false
  }
})

const coreOK = computed(() => !!data.value?.core_ok)
const pending = computed<string[]>(() => data.value?.pending || [])
const listen = computed<string>(() => (data.value?.listen || []).map((p: number) => ':' + p).join('  '))
const sites = computed<any[]>(() => data.value?.sites || [])
const certs = computed<any[]>(() => data.value?.certificates || [])
const enabledCount = computed(() => sites.value.filter((s: any) => s.enabled).length)
const badCertSites = computed(() => sites.value.filter((s: any) => !s.cert_ok).length)
const validCerts = computed(() => certs.value.filter((c: any) => c.status === 'valid').length)
const errCerts = computed(() => certs.value.filter((c: any) => c.status === 'error').length)
const expSoon = computed(() => certs.value.filter((c: any) => c.days_left !== undefined && c.days_left !== null && c.days_left <= 30).length)

function daysText(d: number) {
  if (d === undefined || d === null) return '—'
  if (d < 0) return '已过期'
  return '剩 ' + d + ' 天'
}
function daysClass(d: number) {
  if (d === undefined || d === null) return 'off'
  if (d < 0) return 'err'
  if (d <= 7) return 'err'
  if (d <= 30) return 'warn'
  return 'ok'
}
function barPct(d: number) {
  if (d === undefined || d === null || isNaN(d)) return 5
  return Math.max(4, Math.min(100, Math.round((d / 90) * 100)))
}
</script>

<template>
  <div v-if="loading" class="empty">加载中…</div>
  <div v-else-if="err" class="card">
    <p class="muted">读取概览失败：{{ err }}</p>
    <button @click="toast('请检查应用是否在运行')">知道了</button>
  </div>
  <template v-else>
    <div class="hero" :class="{ bad: !coreOK }">
      <div class="hero-left">
        <div class="hero-eyebrow">Gateway Status · SNI Routing</div>
        <h3 class="hero-title">{{ coreOK ? '✓ HTTPS 网关转发服务运行中' : '⚠ 转发服务 core 未连接' }}</h3>
        <div class="hero-desc">纯字符串 SNI/Host 分流 · 证书到期前自动续期并热加载 · 管理面仅经飞牛网关</div>
        <p v-if="data.core_error" class="small" style="margin: 6px 0 0; color: #fecaca">{{ data.core_error }}</p>
        <p v-if="data.state_restored" class="small" style="margin: 6px 0 0; color: #fde68a">状态文件曾损坏，已用最近快照启动</p>
      </div>
      <div class="hero-chips">
        <div class="hchip"><div class="v mono">{{ listen || '未监听' }}</div><div class="k">当前监听端口</div></div>
        <div class="hchip"><div class="v">30 天</div><div class="k">自动续期阈值</div></div>
      </div>
    </div>

    <div class="kpis">
      <div class="card kpi-box" style="margin-bottom: 0">
        <div class="label">启用站点</div>
        <div class="num">{{ enabledCount }} <span class="small muted" style="font-weight: 400">/ {{ sites.length }}</span></div>
        <div class="foot" :style="badCertSites ? 'color: var(--danger)' : ''">{{ badCertSites ? badCertSites + ' 个站点缺证书' : '证书绑定全部正常' }}</div>
      </div>
      <div class="card kpi-box" style="margin-bottom: 0">
        <div class="label">有效证书</div>
        <div class="num">{{ validCerts }} <span class="small muted" style="font-weight: 400">/ {{ certs.length }}</span></div>
        <div class="foot" :style="errCerts ? 'color: var(--warn)' : ''">{{ errCerts ? errCerts + ' 张签发/续期异常' : '无异常状态证书' }}</div>
      </div>
      <div class="card kpi-box" style="margin-bottom: 0">
        <div class="label">30 天内到期</div>
        <div class="num" :style="expSoon ? 'color: var(--warn)' : ''">{{ expSoon }}</div>
        <div class="foot">{{ expSoon ? '请关注续期窗口与 DNS 凭据' : '证书余量充足' }}</div>
      </div>
      <div class="card kpi-box" style="margin-bottom: 0">
        <div class="label">待处理项</div>
        <div class="num" :style="pending.length ? 'color: var(--warn)' : 'color: var(--ok)'">{{ pending.length }}</div>
        <div class="foot">{{ pending.length ? '建议查看下方明细处理' : '无待办异常项' }}</div>
      </div>
    </div>

    <div class="card" :style="pending.length ? 'border-color: var(--warn)' : ''">
      <div class="card-head"><h2 class="grow" :style="pending.length ? 'color: var(--warn)' : ''">{{ pending.length ? '待处理项（' + pending.length + '）' : '待处理项' }}</h2><span class="badge" :class="pending.length ? 'warn' : 'ok'">{{ pending.length ? '需要关注' : '正常' }}</span></div>
      <ul v-if="pending.length" style="margin: 0; padding-left: 18px">
        <li v-for="(p, i) in pending" :key="i" class="small" style="margin-bottom: 4px">{{ p }}</li>
      </ul>
      <p v-else class="small muted" style="margin: 0">当前没有待处理异常；若证书或站点配置有问题会自动列在这里。</p>
    </div>

    <div class="card">
      <div class="card-head"><h2 class="grow">站点状态</h2><span class="small muted">共 {{ sites.length }} 个</span></div>
      <div v-if="!sites.length" class="empty">还没有站点。到「站点」页新建一个。</div>
      <table v-else class="tbl-cards">
        <thead><tr><th>域名</th><th>端口</th><th>证书</th><th>有效期</th><th>上游</th></tr></thead>
        <tbody>
          <tr v-for="s in sites" :key="s.id">
            <td data-label="域名"><span class="dot" :class="s.enabled ? 'ok' : ''" /> <span class="mono">{{ s.host }}</span></td>
            <td class="num" data-label="端口">{{ s.port }}</td>
            <td data-label="证书"><span class="badge" :class="s.cert_ok ? 'ok' : 'err'">{{ s.cert_ok ? s.cert_name : '缺证书' }}</span></td>
            <td class="num" data-label="有效期"><span class="badge" :class="daysClass(s.expires_in)">{{ daysText(s.expires_in) }}</span></td>
            <td class="mono small" data-label="上游">{{ (s.upstreams || []).map((u: any) => u.url).join(', ') }}</td>
          </tr>
        </tbody>
      </table>
    </div>

    <div class="card">
      <div class="card-head"><h2 class="grow">证书健康度</h2><span class="small muted">进度按 90 天参考余量显示</span></div>
      <div v-if="!certs.length" class="empty">还没有证书。到「证书」页申请或导入。</div>
      <div v-for="c in certs" :key="c.id" style="padding: 10px 0; border-bottom: 1px solid var(--line)">
        <div class="row" style="justify-content: space-between; align-items: baseline">
          <span class="small"><b>{{ c.name }}</b> <span class="mono muted">{{ (c.names || []).join(', ') }}</span></span>
          <span class="badge" :class="c.status !== 'valid' ? 'err' : daysClass(c.days_left)">{{ c.status === 'valid' ? daysText(c.days_left) : c.status === 'error' ? '签发失败' : '签发中' }}</span>
        </div>
        <div class="bar"><i :class="c.status !== 'valid' ? 'err' : c.days_left <= 30 ? 'warn' : 'green'" :style="{ width: barPct(c.days_left) + '%' }" /></div>
        <div class="small muted" style="margin-top: 5px">
          SAN {{ c.san_ok ? '完整' : '不完整' }}<span v-if="c.last_error" style="color: var(--danger)"> · {{ c.last_error }}</span>
        </div>
      </div>
    </div>
  </template>
</template>
