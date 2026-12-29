import { watch } from 'vue'
import { createRouter, createWebHistory } from 'vue-router'
import { locale, tr } from './i18n.js'
import OverviewView from './views/OverviewView.vue'
import ScanView from './views/ScanView.vue'
import ApView from './views/ApView.vue'
import PhishingView from './views/PhishingView.vue'
import DeauthView from './views/DeauthView.vue'
import CrackView from './views/CrackView.vue'
import PlaintextView from './views/PlaintextView.vue'
import PortScanView from './views/PortScanView.vue'
import DosView from './views/DosView.vue'
import WidsView from './views/WidsView.vue'
import PcapView from './views/PcapView.vue'
import ComplianceView from './views/ComplianceView.vue'
import JobsView from './views/JobsView.vue'
import SystemView from './views/SystemView.vue'

export const routes = [
  {
    path: '/', name: 'overview', component: OverviewView,
    meta: {
      title: ['概览', 'Overview'], group: ['总览', 'Overview'], nav: true,
      icon: 'overview',
    },
  },
  {
    path: '/scan', name: 'scan', component: ScanView,
    meta: {
      title: ['热点扫描与认证检测', 'WLAN Scan & Security'], group: ['无线测试', 'Wireless'], nav: true,
      icon: 'scan',
    },
  },
  {
    path: '/ap', name: 'ap', component: ApView,
    meta: {
      title: ['Wi-Fi 热点管理', 'Hotspot Management'], group: ['无线测试', 'Wireless'], nav: true,
      icon: 'ap',
    },
  },
  {
    path: '/plaintext', name: 'plaintext', component: PlaintextView,
    meta: {
      title: ['明文传输检测', 'Cleartext Traffic Detection'], group: ['无线测试', 'Wireless'], nav: true,
      icon: 'plaintext',
    },
  },
  {
    path: '/portscan', name: 'portscan', component: PortScanView,
    meta: {
      title: ['端口开放检测', 'Port Scan'], group: ['无线测试', 'Wireless'], nav: true,
      icon: 'portscan',
    },
  },
  {
    path: '/phishing', name: 'phishing', component: PhishingView,
    meta: {
      title: ['Wi-Fi 钓鱼测试', 'Wi-Fi Phishing Test'], group: ['安全验证', 'Validation'], nav: true,
      icon: 'phishing',
    },
  },
  {
    path: '/deauth', name: 'deauth', component: DeauthView,
    meta: {
      title: ['DeAuth 泛洪检测', 'DeAuth Flood Test'], group: ['安全验证', 'Validation'], nav: true,
      icon: 'deauth',
    },
  },
  {
    path: '/crack', name: 'crack', component: CrackView,
    meta: {
      title: ['握手抓包与密码破解', 'Handshake & Crack'], group: ['安全验证', 'Validation'], nav: true,
      icon: 'crack',
    },
  },
  {
    path: '/dos', name: 'dos', component: DosView,
    meta: {
      title: ['Wi-Fi DoS 测试', 'Wi-Fi DoS Toolkit'], group: ['安全验证', 'Validation'], nav: true,
      icon: 'dos',
    },
  },
  {
    path: '/wids', name: 'wids', component: WidsView,
    meta: {
      title: ['无线入侵检测 (WIDS)', 'Wireless Intrusion Detection (WIDS)'], group: ['安全验证', 'Validation'], nav: true,
      icon: 'wids',
    },
  },
  {
    path: '/pcap', name: 'pcap', component: PcapView,
    meta: {
      title: ['PCAP 流量合规分析', 'PCAP Traffic Analysis'], group: ['安全验证', 'Validation'], nav: true,
      icon: 'pcap',
    },
  },
  {
    path: '/compliance', name: 'compliance', component: ComplianceView,
    meta: {
      title: ['Wi-Fi 安全合规评估', 'Wi-Fi Security Compliance Assessment'], group: ['平台', 'Platform'], nav: true,
      icon: 'compliance',
    },
  },
  {
    path: '/jobs', name: 'jobs', component: JobsView,
    meta: {
      title: ['任务中心', 'Job Center'], group: ['平台', 'Platform'], nav: true,
      icon: 'jobs',
    },
  },
  {
    path: '/system', name: 'system', component: SystemView,
    meta: {
      title: ['系统与工具链', 'System & Toolchain'], group: ['平台', 'Platform'], nav: true,
      icon: 'system',
    },
  },
  { path: '/:pathMatch(.*)*', redirect: '/' },
]

const router = createRouter({
  history: createWebHistory(),
  routes,
  scrollBehavior() {
    return { top: 0 }
  },
})

function applyDocumentTitle(route) {
  if (typeof document === 'undefined') return
  const title = route && route.meta && route.meta.title
  document.title = title ? `${tr(title)} · WiFi Test Tool` : 'WiFi Test Tool'
}

router.afterEach((to) => {
  applyDocumentTitle(to)
})

watch(locale, () => {
  applyDocumentTitle(router.currentRoute.value)
})

export default router
