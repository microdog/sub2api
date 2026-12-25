import { onMounted, onUnmounted, ref, watch, type Ref } from 'vue'
import type { LiveRequestItem, LiveRequestsResponse } from '@/api/usage'

type LiveFetcher = (signal?: AbortSignal) => Promise<LiveRequestsResponse>

function isAbortError(err: unknown): boolean {
  if (!err || typeof err !== 'object') return false
  if ('name' in err && err.name === 'AbortError') return true
  return 'code' in err && err.code === 'ERR_CANCELED'
}

/**
 * Polls the live-requests endpoint while `active` is true and the document is visible.
 * Keeps the previous payload during in-flight polls so the table never flashes empty.
 */
export function useLiveRequests(active: Ref<boolean>, fetcher: LiveFetcher, intervalMs = 1000) {
  const live = ref<LiveRequestItem[]>([])
  const recent = ref<LiveRequestItem[]>([])
  const loading = ref(false)
  const error = ref(false)

  let timer: ReturnType<typeof setTimeout> | null = null
  let controller: AbortController | null = null
  let requestSeq = 0
  let hasLoaded = false
  let disposed = false

  const stopTimer = () => {
    if (timer !== null) {
      clearTimeout(timer)
      timer = null
    }
  }

  const schedule = () => {
    stopTimer()
    if (disposed || !active.value || document.hidden) return
    timer = setTimeout(() => {
      timer = null
      void fetchNow()
    }, intervalMs)
  }

  const fetchNow = async (): Promise<void> => {
    if (disposed || !active.value || document.hidden) return
    stopTimer()
    controller?.abort()
    const current = new AbortController()
    controller = current
    const seq = ++requestSeq
    if (!hasLoaded) loading.value = true
    try {
      const response = await fetcher(current.signal)
      if (disposed || current.signal.aborted || seq !== requestSeq) return
      live.value = response.live || []
      recent.value = response.recent || []
      hasLoaded = true
      error.value = false
    } catch (err: unknown) {
      if (isAbortError(err)) return
      if (disposed || seq !== requestSeq) return
      if (!hasLoaded) error.value = true
    } finally {
      if (seq === requestSeq) {
        loading.value = false
        if (controller === current) controller = null
        schedule()
      }
    }
  }

  const refreshNow = () => {
    if (!active.value || document.hidden) return
    void fetchNow()
  }

  const handleVisibilityChange = () => {
    if (document.hidden) {
      stopTimer()
    } else if (active.value) {
      void fetchNow()
    }
  }

  watch(active, (isActive) => {
    if (isActive) {
      void fetchNow()
    } else {
      stopTimer()
      controller?.abort()
      controller = null
    }
  })

  onMounted(() => {
    document.addEventListener('visibilitychange', handleVisibilityChange)
    if (active.value) void fetchNow()
  })

  onUnmounted(() => {
    disposed = true
    stopTimer()
    controller?.abort()
    controller = null
    document.removeEventListener('visibilitychange', handleVisibilityChange)
  })

  return { live, recent, loading, error, refreshNow }
}
