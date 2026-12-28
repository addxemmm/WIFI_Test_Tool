import { createRouter, createWebHistory } from 'vue-router'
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
      icon: 'M4 4h7v7H4zM13 4h7v7h-7zM4 13h7v7H4zM13 13h7v7h-7z',
    },
  },
  {
    path: '/scan', name: 'scan', component: ScanView,
    meta: {
      title: ['热点扫描与认证检测', 'Scan & Security'], group: ['无线测试', 'Wireless'], nav: true,
      icon: 'M12 20a8 8 0 1 0 0-16 8 8 0 0 0 0 16ZM12 8v8M8 12h8',
    },
  },
  {
    path: '/ap', name: 'ap', component: ApView,
    meta: {
      title: ['热点管理', 'Hotspot'], group: ['无线测试', 'Wireless'], nav: true,
      icon: 'M12 20h.01M8.5 16.5a5 5 0 0 1 7 0M5.5 13.5a9 9 0 0 1 13 0M2.5 10.5a13 13 0 0 1 19 0',
    },
  },
  {
    path: '/plaintext', name: 'plaintext', component: PlaintextView,
    meta: {
      title: ['明文传输检测', 'Plaintext Detection'], group: ['无线测试', 'Wireless'], nav: true,
      icon: 'M6 3h8l4 4v14H6V3ZM14 3v4h4M9 12h6M9 16h6',
    },
  },
  {
    path: '/portscan', name: 'portscan', component: PortScanView,
    meta: {
      title: ['端口开放检测', 'Port Scan'], group: ['无线测试', 'Wireless'], nav: true,
      icon: 'M4 5h16v14H4zM7 9l3 3-3 3M13 15h4',
    },
  },
  {
    path: '/phishing', name: 'phishing', component: PhishingView,
    meta: {
      title: ['Wi-Fi 钓鱼测试', 'Phishing Test'], group: ['安全验证', 'Validation'], nav: true,
      icon: 'M12 3 2 20h20L12 3ZM12 9v5M12 17h.01',
    },
  },
  {
    path: '/deauth', name: 'deauth', component: DeauthView,
    meta: {
      title: ['DeAuth 泛洪检测', 'DeAuth Test'], group: ['安全验证', 'Validation'], nav: true,
      icon: 'M13 2 4 14h7l-1 8 9-12h-7l1-8Z',
    },
  },
  {
    path: '/crack', name: 'crack', component: CrackView,
    meta: {
      title: ['握手抓包与密码破解', 'Handshake & Crack'], group: ['安全验证', 'Validation'], nav: true,
      icon: 'M14 7a4 4 0 1 0-3.5 4L4 17.5V21h3.5l1-1v-2h2v-2l1.5-1.5A4 4 0 0 0 14 7ZM16.5 8.5h.01',
    },
  },
  {
    path: '/dos', name: 'dos', component: DosView,
    meta: {
      title: ['Wi-Fi DoS 测试', 'DoS Toolkit'], group: ['安全验证', 'Validation'], nav: true,
      icon: 'M3 12h4l3-8 4 16 3-8h4',
    },
  },
  {
    path: '/wids', name: 'wids', component: WidsView,
    meta: {
      title: ['无线入侵检测 (WIDS)', 'Wireless IDS'], group: ['安全验证', 'Validation'], nav: true,
      icon: 'M3 12h4l2-6 4 12 2-6h6',
    },
  },
  {
    path: '/pcap', name: 'pcap', component: PcapView,
    meta: {
      title: ['PCAP 流量分析', 'PCAP Traffic Analysis'], group: ['安全验证', 'Validation'], nav: true,
      icon: 'M4 5h16v14H4zM7 9h10M7 13h6M7 17h9',
    },
  },
  {
    path: '/compliance', name: 'compliance', component: ComplianceView,
    meta: {
      title: ['安全合规评估', 'Compliance Assessment'], group: ['平台', 'Platform'], nav: true,
      icon: 'M7 3h10l2 2v16H5V5l2-2ZM9 9h6M9 13h6M9 17h4',
    },
  },
  {
    path: '/jobs', name: 'jobs', component: JobsView,
    meta: {
      title: ['任务中心', 'Jobs'], group: ['平台', 'Platform'], nav: true,
      icon: 'M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01',
    },
  },
  {
    path: '/system', name: 'system', component: SystemView,
    meta: {
      title: ['系统与工具链', 'System & Tools'], group: ['平台', 'Platform'], nav: true,
      icon: 'M4 6h10M18 6h2M4 12h2M10 12h10M4 18h7M15 18h5M14 4v4M8 10v4M12 16v4',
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

router.afterEach((to) => {
  const title = to.meta && to.meta.title
  if (title) {
    document.title = `${title[0]} · WiFi Test Tool`
  }
})

export default router
