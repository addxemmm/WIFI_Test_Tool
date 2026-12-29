import { nextTick, onUnmounted, watch } from 'vue'

/**
 * Keeps keyboard focus inside `containerRef` while `isOpen` is truthy and
 * restores focus to the previously focused element when it closes.
 * Returns `{ focusFirst }` so callers can move focus programmatically.
 */
export function useFocusTrap(isOpen, containerRef, options = {}) {
  let previouslyFocused = null
  let bound = false

  function focusables() {
    const root = containerRef.value
    if (!root) return []
    return [...root.querySelectorAll(
      'a[href], button:not(:disabled), input:not(:disabled), select:not(:disabled), textarea:not(:disabled), [tabindex]:not([tabindex="-1"])',
    )]
  }

  function focusFirst() {
    nextTick(() => {
      const list = focusables()
      const preferred = options.initialFocus ? options.initialFocus() : null
      if (preferred && typeof preferred.focus === 'function') preferred.focus()
      else if (list.length) list[0].focus()
      else if (containerRef.value) containerRef.value.focus()
    })
  }

  function onKeydown(e) {
    if (e.key !== 'Tab') return
    const root = containerRef.value
    if (!root) return
    const list = focusables()
    if (!list.length) {
      e.preventDefault()
      root.focus()
      return
    }
    const first = list[0]
    const last = list[list.length - 1]
    const active = document.activeElement
    if (!root.contains(active)) {
      e.preventDefault()
      first.focus()
      return
    }
    if (e.shiftKey && active === first) {
      e.preventDefault()
      last.focus()
    } else if (!e.shiftKey && active === last) {
      e.preventDefault()
      first.focus()
    }
  }

  function bind() {
    if (bound) return
    document.addEventListener('keydown', onKeydown)
    bound = true
  }

  function unbind(restore) {
    if (bound) {
      document.removeEventListener('keydown', onKeydown)
      bound = false
    }
    if (restore && previouslyFocused && typeof previouslyFocused.focus === 'function') {
      const el = previouslyFocused
      nextTick(() => el.focus())
    }
    previouslyFocused = null
  }

  watch(
    isOpen,
    (open) => {
      if (typeof document === 'undefined') return
      if (open) {
        previouslyFocused = document.activeElement
        bind()
        focusFirst()
      } else {
        unbind(true)
      }
    },
    { immediate: true },
  )

  onUnmounted(() => unbind(false))

  return { focusFirst }
}
