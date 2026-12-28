<script setup>
import { computed, onMounted, onUnmounted, reactive, ref } from 'vue'
import { api } from '../api.js'
import { L } from '../i18n.js'
import { toast, toastError } from '../toast.js'
import JobTerminal from '../components/JobTerminal.vue'

const catalog = ref([])
const defaultTimeout = ref(180)
const vm = ref(null)
const vmLoading = ref(true)
const vmBusy = ref(false)
const vmError = ref('')
const vmIfaces = ref([])
const ifaceNote = ref('')
let pollTimer = null

const runOpen = ref(false)
const runTarget = ref(null)
const runError = ref('')
const runForm = reactive({ mode: 'ap', interface: '', command: '', ssid: '', psk: '', timeout_sec: 180 })

const jobId = ref('')
const initialJob = ref(null)
const activeJob = ref(null)

const running = computed(() => activeJob.value && activeJob.value.status === 'running')
const vmState = computed(() => (vm.value ? vm.value.state : 'unavailable'))
const vmPillClass = computed(() => {
  if (vmState.value === 'running') return 'success'
  if (vmState.value === 'starting') return 'info'
  if (vmState.value === 'error') return 'danger'
  if (vmState.value === 'unavailable') return 'warning'
  return 'neutral'
})
const vmStateText = computed(() => {
  switch (vmState.value) {
    case 'running': return L('运行中', 'Running')
    case 'starting': return L('启动中', 'Starting')
    case 'error': return L('异常', 'Error')
    case 'unavailable': return L('不可用', 'Unavailable')
    default: return L('已停止', 'Stopped')
  }
})

const verdict = computed(() => (activeJob.value && activeJob.value.result && activeJob.value.result.verdict) || null)
const verdictClass = computed(() => {
  const code = verdict.value && verdict.value.code
  if (code === 'vulnerable') return 'vulnerable'
  if (code === 'not_vulnerable') return 'safe'
  if (code === 'ap_ready' || code === 'pending' || !code) return 'pending'
  return 'warning'
})
const verdictTitle = computed(() => {
  const code = verdict.value && verdict.value.code
  if (code === 'vulnerable') return L('存在漏洞（测试不通过）', 'Vulnerable (test failed)')
  if (code === 'not_vulnerable') return L('未发现漏洞（测试通过）', 'Not vulnerable (test passed)')
  if (code === 'ap_ready') return L('测试热点已就绪', 'Test AP ready')
  if (code === 'environment_warning') return L('环境提示', 'Environment warning')
  if (code === 'inconclusive') return L('结果不确定', 'Inconclusive')
  return L('测试运行中', 'Running')
})

async function loadAll() {
  try {
    const [catRes, st] = await Promise.all([api.fragCatalog(), api.fragStatus()])
    catalog.value = catRes.cases || []
    defaultTimeout.value = catRes.default_timeout || 180
    vm.value = st
    if (st.running) loadInterfaces()
  } catch (err) {
    vmError.value = err.message || String(err)
  } finally {
    vmLoading.value = false
  }
}

async function refreshVM() {
  try {
    const st = await api.fragStatus()
    vm.value = st
    if (st.running && !vmIfaces.value.length) loadInterfaces()
  } catch (_) { /* transient */ }
}

async function loadInterfaces() {
  ifaceNote.value = ''
  try {
    const res = await api.fragInterfaces()
    vmIfaces.value = res.interfaces || []
    if (!vmIfaces.value.length) {
      ifaceNote.value = L('VM 内未检测到无线网卡。请确认已插入 FragAttacks 支持的 USB 网卡（如 MT76x2u / ath9k_htc），当前 rtl8814au 等新网卡仅在宿主机 6.x 驱动下可用。', 'No wireless interface inside the VM. Attach a USB adapter supported by the patched Linux 5.8 drivers (e.g. MT76x2u / ath9k_htc). Newer adapters such as RTL8814AU are only driven by the host 6.x kernel.')
    }
  } catch (err) {
    vmIfaces.value = []
    ifaceNote.value = err.message || String(err)
  }
}

async function startVM() {
  vmBusy.value = true
  vmError.value = ''
  try {
    vm.value = await api.fragVMStart()
    toast(L('FragAttacks 虚拟机已启动', 'FragAttacks VM started'))
    await loadInterfaces()
  } catch (err) {
    vmError.value = err.message || String(err)
    if (err.body && err.body.status) vm.value = err.body.status
    toastError(err)
  } finally {
    vmBusy.value = false
  }
}

async function stopVM() {
  vmBusy.value = true
  try {
    vm.value = await api.fragVMStop()
    vmIfaces.value = []
    ifaceNote.value = ''
    toast(L('FragAttacks 虚拟机已停止', 'FragAttacks VM stopped'), 'info')
  } catch (err) {
    toastError(err)
  } finally {
    vmBusy.value = false
  }
}

function openRun(tc) {
  runTarget.value = tc
  runForm.mode = tc.recommended_mode === 'sta' ? 'sta' : 'ap'
  runForm.command = tc.command
  runForm.interface = runForm.interface || (vmIfaces.value[0] && vmIfaces.value[0].name) || ''
  runForm.ssid = ''
  runForm.psk = ''
  runForm.timeout_sec = defaultTimeout.value
  runError.value = ''
  runOpen.value = true
  if (vm.value && vm.value.running) loadInterfaces()
}

async function startTest() {
  runError.value = ''
  if (!runForm.interface.trim()) {
    runError.value = L('请填写 VM 内无线网卡名称', 'Enter the wireless interface inside the VM')
    return
  }
  if (runForm.mode === 'sta' && (!runForm.ssid.trim() || !runForm.psk.trim())) {
    runError.value = L('STA 模式需要填写目标 SSID 与密码', 'STA mode requires target SSID and password')
    return
  }
  if (!runForm.command.trim()) {
    runError.value = L('测试命令不能为空', 'Command is required')
    return
  }
  try {
    const job = await api.fragRun({
      case_id: runTarget.value ? runTarget.value.id : '',
      interface: runForm.interface.trim(),
      mode: runForm.mode,
      command: runForm.command.trim(),
      ssid: runForm.mode === 'sta' ? runForm.ssid.trim() : '',
      psk: runForm.mode === 'sta' ? runForm.psk : '',
      timeout_sec: Number(runForm.timeout_sec) || defaultTimeout.value,
    })
    initialJob.value = job
    activeJob.value = job
    jobId.value = job.id
    runOpen.value = false
    if (vm.value && !vm.value.running) refreshVM()
  } catch (err) {
    runError.value = err.message || String(err)
    toastError(err)
  }
}

function modeLabel(m) {
  if (m === 'ap') return L('AP 模式（测试客户端）', 'AP mode (test client)')
  if (m === 'sta') return L('STA 模式（测试 AP）', 'STA mode (test AP)')
  return L('AP / STA 均可', 'AP or STA')
}
function fmtSize(bytes) {
  if (!bytes) return '—'
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(0)} KB`
  return `${(bytes / 1024 / 1024).toFixed(1)} MB`
}
function isAttached(adapter) {
  const id = `${adapter.vid}:${adapter.pid}`
  return Boolean(vm.value && vm.value.attached_usb && vm.value.attached_usb.includes(id))
}

onMounted(() => {
  loadAll()
  pollTimer = setInterval(refreshVM, 5000)
})
onUnmounted(() => clearInterval(pollTimer))
</script>

<template>
  <section>
    <header class="page-header">
      <div>
        <p class="eyebrow">FragAttacks · CVE-2020-24586 … CVE-2020-26145</p>
        <h1>{{ L('FragAttacks 漏洞验证', 'FragAttacks CVE Verification') }}</h1>
        <p>{{ L('漏洞验证环境运行在容器内的 QEMU/KVM 虚拟机中：VM 自带旧版 Linux 5.8 内核与 fragattacks 补丁驱动，通过 USB 直通使用无线网卡。宿主机内核与驱动完全不需要更换。', 'The verification environment runs in a QEMU/KVM VM inside the container. The VM boots the legacy Linux 5.8 kernel with patched fragattacks drivers and receives the USB adapter via passthrough. The host kernel and drivers are never modified.') }}</p>
      </div>
      <div class="page-actions">
        <span class="status-pill" :class="vmPillClass"><span class="dot"></span>VM {{ vmStateText }}</span>
      </div>
    </header>

    <div v-if="vm && !vm.available" class="notice warning mb">
      <span class="notice-mark">!</span>
      <div>
        <strong>{{ L('FragAttacks VM 当前不可用', 'FragAttacks VM unavailable') }}</strong>
        <p>{{ vm.reason || L('缺少 /dev/kvm、QEMU 或 VM 磁盘镜像。', 'Missing /dev/kvm, QEMU or the VM disk image.') }}</p>
      </div>
    </div>

    <div v-if="vmError" class="error-panel mb">
      <strong>{{ L('虚拟机操作失败', 'VM operation failed') }}</strong>
      <p>{{ vmError }}</p>
      <pre v-if="vm && vm.serial_tail" class="pre" style="margin-top: 8px">{{ vm.serial_tail }}</pre>
      <button class="button secondary small" type="button" @click="refreshVM">{{ L('刷新状态', 'Refresh') }}</button>
    </div>

    <div class="grid two wide-left mb">
      <div class="card card-pad">
        <div class="card-head">
          <div>
            <h2>{{ L('隔离验证环境', 'Isolated verification VM') }}</h2>
            <p>{{ L('容器内 QEMU 虚拟机：Linux 5.8 + fragattacks-drivers58 + fragattack 1.3', 'In-container QEMU VM: Linux 5.8 + fragattacks-drivers58 + fragattack 1.3') }}</p>
          </div>
          <span class="status-pill" :class="vmPillClass"><span class="dot"></span>{{ vmStateText }}</span>
        </div>
        <dl v-if="vm" class="summary-list">
          <div class="summary-item"><dt>KVM</dt><dd>{{ vm.kvm ? L('可用', 'Available') : L('不可用', 'Unavailable') }}</dd></div>
          <div class="summary-item"><dt>{{ L('磁盘镜像', 'Disk image') }}</dt><dd>{{ fmtSize(vm.disk_bytes) }}</dd></div>
          <div class="summary-item"><dt>{{ L('内核', 'Kernel') }}</dt><dd class="mono">{{ vm.kernel || '—' }}</dd></div>
          <div class="summary-item"><dt>Agent</dt><dd class="mono">{{ vm.agent_reachable ? 'v' + (vm.agent_version || '?') : '—' }}</dd></div>
          <div class="summary-item"><dt>fragattack.py</dt><dd>{{ vm.agent_reachable ? (vm.fragattack ? L('已就绪', 'Ready') : L('未找到', 'Missing')) : '—' }}</dd></div>
          <div class="summary-item"><dt>{{ L('USB 直通', 'USB passthrough') }}</dt><dd>{{ vm.attached_usb && vm.attached_usb.length ? vm.attached_usb.join(', ') : L('无', 'None') }}</dd></div>
        </dl>
        <div v-if="vm && vm.error" class="error-panel mt">
          <strong>{{ L('VM 异常退出', 'VM exited with an error') }}</strong>
          <p>{{ vm.error }}</p>
          <pre v-if="vm.serial_tail" class="pre" style="margin-top: 8px">{{ vm.serial_tail }}</pre>
        </div>
        <div class="form-actions">
          <button v-if="vm && vm.running" class="button danger" type="button" :disabled="vmBusy" @click="stopVM">
            {{ vmBusy ? L('处理中…', 'Working…') : L('停止 VM', 'Stop VM') }}
          </button>
          <button v-else class="button primary" type="button" :disabled="vmBusy || !vm || !vm.available" @click="startVM">
            {{ vmBusy ? L('启动中…（约 15-40 秒）', 'Starting… (15-40s)') : L('启动 VM', 'Start VM') }}
          </button>
        </div>
      </div>

      <div class="stack">
        <div class="card card-pad">
          <div class="card-head">
            <div>
              <h2>{{ L('VM 内无线网卡', 'Wireless interfaces in VM') }}</h2>
              <p>{{ L('USB 直通后由 5.8 补丁驱动识别', 'Exposed via USB passthrough and recognized by patched 5.8 drivers') }}</p>
            </div>
            <button class="button secondary small" type="button" :disabled="!vm || !vm.running" @click="loadInterfaces">{{ L('刷新', 'Refresh') }}</button>
          </div>
          <div v-if="vmIfaces.length" class="table-wrap">
            <table>
              <thead><tr><th>{{ L('接口', 'Interface') }}</th><th>MAC</th><th>{{ L('驱动', 'Driver') }}</th></tr></thead>
              <tbody>
                <tr v-for="it in vmIfaces" :key="it.name">
                  <td class="mono">{{ it.name }}</td>
                  <td class="mono">{{ it.mac || '—' }}</td>
                  <td class="mono">{{ it.driver || '—' }}</td>
                </tr>
              </tbody>
            </table>
          </div>
          <div v-else class="empty">{{ vm && vm.running ? (ifaceNote || L('正在探测 VM 内无线网卡…', 'Probing VM wireless interfaces…')) : L('VM 未运行', 'VM is not running') }}</div>
          <div v-if="vm && vm.running && vmIfaces.length === 0 && ifaceNote" class="notice warning mt">
            <span class="notice-mark">!</span>
            <div><p>{{ ifaceNote }}</p></div>
          </div>
        </div>

        <div class="card card-pad">
          <div class="card-head">
            <div>
              <h2>{{ L('宿主机 USB 无线网卡', 'Host USB Wi-Fi adapters') }}</h2>
              <p>{{ L('启动 VM 时自动直通（排除上行链路）；停止时重新绑定宿主机驱动', 'Auto-attached on VM start (uplink excluded); rebound to the host driver on stop') }}</p>
            </div>
          </div>
          <div v-if="vm && vm.usb_devices && vm.usb_devices.length" class="table-wrap">
            <table>
              <thead><tr><th>{{ L('设备', 'Device') }}</th><th>ID</th><th>{{ L('驱动', 'Driver') }}</th><th>{{ L('接口', 'Interfaces') }}</th><th></th></tr></thead>
              <tbody>
                <tr v-for="d in vm.usb_devices" :key="d.bus_path + d.vid + d.pid">
                  <td><span class="table-primary">{{ d.product || 'USB Wi-Fi' }}</span><span class="table-secondary">{{ d.bus_path }}</span></td>
                  <td class="mono">{{ d.vid }}:{{ d.pid }}</td>
                  <td class="mono">{{ d.driver || '—' }}</td>
                  <td class="mono small">{{ (d.interfaces || []).join(', ') || '—' }}</td>
                  <td><span v-if="isAttached(d)" class="badge info">{{ L('已直通', 'attached') }}</span></td>
                </tr>
              </tbody>
            </table>
          </div>
          <div v-else class="empty">{{ L('未发现 USB 无线网卡', 'No USB Wi-Fi adapter detected') }}</div>
        </div>
      </div>
    </div>

    <div class="card card-pad mb">
      <div class="card-head">
        <div>
          <h2>{{ L('CVE 测试用例', 'CVE test cases') }}</h2>
          <p>{{ L('判定标准：出现 “TEST COMPLETED SUCCESSFULLY” 表示设备存在漏洞（测试不通过）；出现 “Test timed out!” 表示未发现漏洞（测试通过）。', 'Verdict: "TEST COMPLETED SUCCESSFULLY" means the device is vulnerable (test fails); "Test timed out!" means no vulnerability was observed (test passes).') }}</p>
        </div>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>CVE</th>
              <th>{{ L('漏洞名称', 'Vulnerability') }}</th>
              <th>{{ L('测试命令', 'Command') }}</th>
              <th>{{ L('建议模式', 'Recommended mode') }}</th>
              <th class="table-actions">{{ L('操作', 'Action') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="tc in catalog" :key="tc.id">
              <td><span class="cve-id">{{ tc.id }}</span></td>
              <td>
                <span class="table-primary">{{ tc.name }}</span>
                <span class="table-secondary">{{ tc.description }}</span>
                <span v-if="tc.note" class="table-secondary warn-text">{{ tc.note }}</span>
              </td>
              <td class="mono small">{{ tc.command }}</td>
              <td><span class="badge" :class="tc.recommended_mode === 'any' ? 'neutral' : 'info'">{{ modeLabel(tc.recommended_mode) }}</span></td>
              <td class="table-actions">
                <button class="button primary small" type="button" :disabled="running" @click="openRun(tc)">{{ L('验证', 'Run') }}</button>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>

    <div v-if="jobId" class="card card-pad mb">
      <div class="card-head">
        <div>
          <h2>{{ L('验证任务', 'Verification job') }}</h2>
          <p>{{ activeJob && activeJob.result && activeJob.result.name ? activeJob.result.name : '' }} {{ activeJob && activeJob.result ? '· ' + activeJob.result.command : '' }}</p>
        </div>
        <span v-if="verdict" class="badge" :class="verdictClass === 'vulnerable' ? 'danger' : verdictClass === 'safe' ? 'success' : verdictClass === 'warning' ? 'warning' : 'info'">{{ verdictTitle }}</span>
      </div>
      <div v-if="verdict" class="verdict-card mb" :class="verdictClass">
        <strong>{{ verdictTitle }}</strong>
        <p>{{ verdict.summary }}</p>
        <p v-if="verdict.environment_warning">{{ L('警告：VM 内驱动检测报告 “not running patched drivers”，结果可能不准确。', 'Warning: the VM reported "not running patched drivers"; results may be inaccurate.') }}</p>
      </div>
      <JobTerminal
        :job-id="jobId"
        :initial-job="initialJob"
        @update:job="activeJob = $event"
      />
      <div v-if="activeJob && activeJob.result && activeJob.result.case_id && activeJob.status !== 'running'" class="mt">
        <dl class="summary-list three">
          <div class="summary-item"><dt>CVE</dt><dd class="mono">{{ activeJob.result.case_id }}</dd></div>
          <div class="summary-item"><dt>{{ L('模式', 'Mode') }}</dt><dd>{{ activeJob.result.mode === 'ap' ? 'AP' : 'STA' }}</dd></div>
          <div class="summary-item"><dt>{{ L('退出码', 'Exit code') }}</dt><dd>{{ activeJob.result.exit_code ?? '—' }}</dd></div>
        </dl>
      </div>
    </div>

    <div class="notice info">
      <span class="notice-mark">i</span>
      <div>
        <strong>{{ L('为什么不需要修改宿主机内核？', 'Why no host kernel changes?') }}</strong>
        <p>{{ L('容器与宿主机共享内核，直接在容器里加载 fragattacks 补丁驱动仍然等同于修改宿主机内核。本工具把旧版 Linux 5.8 内核、补丁驱动与 fragattack.py 封装成独立虚拟机（QEMU/KVM），仅把 USB 无线网卡通过直通交给虚拟机；宿主机保持原厂 Ubuntu 24.04 内核与驱动。', 'Containers share the host kernel, so loading patched fragattacks modules in a container would still modify the host kernel. This tool packages the legacy Linux 5.8 kernel, patched drivers and fragattack.py in a dedicated QEMU/KVM VM and only passes the USB Wi-Fi adapter through. The host keeps its stock Ubuntu 24.04 kernel and drivers.') }}</p>
      </div>
    </div>

    <div v-if="runOpen" class="modal-backdrop" @click.self="runOpen = false">
      <div class="modal card" role="dialog" aria-modal="true" style="max-width: 640px">
        <div class="modal-head">
          <div class="dialog-icon">?</div>
          <div>
            <h2>{{ L('运行 FragAttacks 验证', 'Run FragAttacks verification') }}</h2>
            <p class="muted small" style="margin: 5px 0 0">{{ runTarget ? `${runTarget.id} · ${runTarget.name}` : '' }}</p>
          </div>
        </div>
        <div class="modal-body">
          <div class="form-grid">
            <div class="field full">
              <span>{{ L('测试模式', 'Test mode') }}</span>
              <div class="mode-grid">
                <button class="mode-card" :class="{ active: runForm.mode === 'ap' }" type="button" @click="runForm.mode = 'ap'">
                  <strong>{{ L('AP 模式', 'AP mode') }} <span class="tag">--ap</span></strong>
                  <p>{{ L('工具作为测试热点（testnetwork / abcdefgh），被测客户端设备连接后自动执行测试。', 'The tool acts as a test AP (testnetwork / abcdefgh); the client under test connects and is tested.') }}</p>
                </button>
                <button class="mode-card" :class="{ active: runForm.mode === 'sta' }" type="button" @click="runForm.mode = 'sta'">
                  <strong>{{ L('STA 模式', 'STA mode') }}</strong>
                  <p>{{ L('工具作为客户端连接目标热点（使用下方 SSID/密码），对被测 AP 执行测试。', 'The tool connects to the target AP with the SSID/password below and tests the AP.') }}</p>
                </button>
              </div>
            </div>
            <label class="field">
              <span>{{ L('VM 内无线网卡', 'Interface inside VM') }}<i class="req">*</i></span>
              <input v-model="runForm.interface" type="text" class="mono" list="vm-iface-list" placeholder="wlx... / wlan0">
              <datalist id="vm-iface-list">
                <option v-for="it in vmIfaces" :key="it.name" :value="it.name">{{ it.driver }}</option>
              </datalist>
              <small v-if="ifaceNote" class="warn-text">{{ ifaceNote }}</small>
              <small v-else>{{ L('来自 VM 内 /sys/class/net 的无线接口', 'Wireless interfaces reported by the guest agent') }}</small>
            </label>
            <label class="field">
              <span>{{ L('超时（秒）', 'Timeout (seconds)') }}</span>
              <input v-model.number="runForm.timeout_sec" type="number" min="20" max="900">
              <small>{{ L('范围 20-900 秒', 'Range 20-900 seconds') }}</small>
            </label>
            <template v-if="runForm.mode === 'sta'">
              <label class="field">
                <span>{{ L('目标 SSID', 'Target SSID') }}<i class="req">*</i></span>
                <input v-model="runForm.ssid" type="text" maxlength="32" placeholder="TestAP">
              </label>
              <label class="field">
                <span>{{ L('目标密码 (PSK)', 'Target PSK') }}<i class="req">*</i></span>
                <input v-model="runForm.psk" type="text" maxlength="63" autocomplete="off" placeholder="8-63 characters">
              </label>
            </template>
            <label class="field full">
              <span>{{ L('fragattack.py 命令（可编辑）', 'fragattack.py command (editable)') }}<i class="req">*</i></span>
              <input v-model="runForm.command" type="text" class="mono" placeholder="ping I,E,P">
              <small>{{ L('命令参数会作为独立参数传给 fragattack.py <iface> [--ap] <command>', 'Arguments are passed to fragattack.py <iface> [--ap] <command>') }}</small>
            </label>
          </div>
          <div v-if="runError" class="error-panel mt">
            <strong>{{ L('无法启动验证', 'Cannot start verification') }}</strong>
            <p>{{ runError }}</p>
          </div>
        </div>
        <div class="modal-actions">
          <button class="button secondary" type="button" @click="runOpen = false">{{ L('取消', 'Cancel') }}</button>
          <button class="button primary" type="button" @click="startTest">{{ L('启动验证', 'Run verification') }}</button>
        </div>
      </div>
    </div>
  </section>
</template>
