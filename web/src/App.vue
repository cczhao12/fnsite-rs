<script setup lang="ts">
import { onMounted, provide, ref } from 'vue'
import Overview from './views/Overview.vue'
import Sites from './views/Sites.vue'
import Certs from './views/Certs.vue'
import Logs from './views/Logs.vue'
import Settings from './views/Settings.vue'
import { api } from './api'
import logoUrl from './assets/logo.png'

const tab = ref('overview')
const tick = ref(0)
const version = ref('')
const toast = ref<{ msg: string; err: boolean } | null>(null)

const tabs = [
  { k: 'overview', t: '概览' },
  { k: 'sites', t: '站点' },
  { k: 'certs', t: '证书' },
  { k: 'logs', t: '日志' },
  { k: 'settings', t: '设置' },
]

let toastTimer: number | undefined
provide('toast', (msg: string, err = false) => {
  toast.value = { msg, err }
  window.clearTimeout(toastTimer)
  toastTimer = window.setTimeout(() => (toast.value = null), err ? 6000 : 2600)
})

provide('refresh', () => (tick.value += 1))

onMounted(async () => {
  try {
    const p = await api.ping()
    version.value = p.version
  } catch {
    /* 首页的错误由 Overview 自己展示 */
  }
})
</script>

<template>
  <div class="app">
    <div class="brand-bar">
      <img class="brand-logo" :src="logoUrl" alt="fnSite" />
      <div>
        <div class="brand-title"><h1>fnSite</h1><span class="badge-20">2.0</span></div>
        <div class="brand-sub">飞牛 NAS HTTPS 安全网关 · 单端口 SNI 智能分流</div>
      </div>
      <div class="spacer" style="flex: 1" />
      <div class="brand-right">
        <span class="small muted mono">{{ version ? 'v' + version : 'v2.0.0' }}</span>
        <button class="ghost" @click="tick += 1">↻ 刷新</button>
      </div>
    </div>

    <div class="tabs">
      <button v-for="t in tabs" :key="t.k" class="tab" :class="{ on: tab === t.k }" @click="tab = t.k">
        {{ t.t }}
      </button>
    </div>

    <Overview v-if="tab === 'overview'" :key="'o' + tick" />
    <Sites v-else-if="tab === 'sites'" :key="'s' + tick" />
    <Certs v-else-if="tab === 'certs'" :key="'c' + tick" />
    <Logs v-else-if="tab === 'logs'" :key="'l' + tick" />
    <Settings v-else :key="'g' + tick" />

    <div class="bottom-nav">
      <button v-for="t in tabs" :key="t.k" :class="{ on: tab === t.k }" @click="tab = t.k">{{ t.t }}</button>
    </div>

    <div v-if="toast" class="toast" :class="{ err: toast.err }">{{ toast.msg }}</div>
  </div>
</template>
