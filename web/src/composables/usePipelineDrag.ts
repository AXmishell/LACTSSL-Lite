// 流程节点拖动排序：使用指针事件 + ghost 卡片实现跟随动画。
// 原生 HTML5 DnD 无法在拖动过程中平滑移动其他卡片，这里把布局测量与
// 插入位置计算集中到组合式函数，弹窗组件只负责渲染。
import { nextTick, onUnmounted, ref, type Ref } from 'vue'
import type { PipelineNode, TaskFormState } from '../types'

interface DragMetric {
  id: string
  top: number
  height: number
  cardTop: number
  cardBottom: number
}

export interface PipelineDragOptions {
  form: TaskFormState
  selectedNodeId: Ref<string>
  listRef: Ref<HTMLElement | null>
  onSelect?: (node: PipelineNode) => void
}

export function usePipelineDrag(options: PipelineDragOptions) {
  const { form, selectedNodeId, listRef } = options
  const draggingId = ref('')
  const itemShifts = ref<Record<string, number>>({})
  const settling = ref(false)

  let dragFrom = -1
  let dragNodeId = ''
  let dragCardEl: HTMLElement | null = null
  let dragGhostEl: HTMLElement | null = null
  let dragTrackEl: HTMLElement | null = null
  let dragMetrics: DragMetric[] = []
  let dragInsertIndex = -1
  let dragGhostHeight = 0
  let dragPointerId = -1
  let dragStartX = 0
  let dragStartY = 0
  let dragLastX = 0
  let dragLastY = 0
  let dragGrabX = 0
  let dragGrabY = 0
  let dragRaf = 0
  let dragActive = false
  let suppressClick = false

  function itemShiftStyle(id: string): Record<string, string> | undefined {
    const shift = itemShifts.value[id]
    if (!shift) return undefined
    return { transform: `translateY(${shift}px)` }
  }

  function selectNode(node: PipelineNode): void {
    if (suppressClick) return
    options.onSelect?.(node)
  }

  function onHandlePointerDown(event: PointerEvent, index: number, node: PipelineNode): void {
    if (index < 1) return
    if (event.pointerType === 'mouse' && event.button !== 0) return
    const handle = event.currentTarget as HTMLElement | null
    const card = handle?.closest<HTMLElement>('.pipeline-node') || null
    if (!handle || !card) return
    // 在按下时选中模块，避免松手提交后再切换右侧配置面板造成一帧卡顿。
    selectedNodeId.value = node.id
    try {
      handle.setPointerCapture(event.pointerId)
    } catch {
      // 某些浏览器/输入设备不支持指针捕获，window 上的监听仍然可以兜底。
    }
    const rect = card.getBoundingClientRect()
    dragFrom = index
    dragNodeId = node.id
    dragCardEl = card
    dragPointerId = event.pointerId
    dragStartX = dragLastX = event.clientX
    dragStartY = dragLastY = event.clientY
    dragGrabX = event.clientX - rect.left
    dragGrabY = event.clientY - rect.top
    dragActive = false
    dragInsertIndex = -1
    window.addEventListener('pointermove', onPointerMove)
    window.addEventListener('pointerup', onPointerUp)
    window.addEventListener('pointercancel', onPointerCancel)
  }

  function onPointerMove(event: PointerEvent): void {
    if (event.pointerId !== dragPointerId) return
    dragLastX = event.clientX
    dragLastY = event.clientY
    if (dragActive) return
    if (Math.hypot(event.clientX - dragStartX, event.clientY - dragStartY) < 4) return
    startDrag()
  }

  function startDrag(): void {
    if (!dragCardEl) return
    dragActive = true
    draggingId.value = dragNodeId
    document.body.classList.add('pipeline-dragging')

    // 记录拖动开始时的布局位置。getBoundingClientRect 能保留小数高度，
    // 避免用 offsetHeight 取整后多张卡片累计出可见的位置偏差。
    itemShifts.value = {}
    dragTrackEl = listRef.value?.querySelector<HTMLElement>('.pipeline-track') || null
    if (dragTrackEl) {
      const trackRect = dragTrackEl.getBoundingClientRect()
      dragMetrics = Array.from(dragTrackEl.querySelectorAll<HTMLElement>('.pipeline-item')).map((el, index) => {
        const rect = el.getBoundingClientRect()
        const card = el.querySelector<HTMLElement>('.pipeline-node')
        const cardRect = card ? card.getBoundingClientRect() : rect
        return {
          id: form.pipeline[index]?.id || '',
          top: rect.top - trackRect.top,
          height: rect.height,
          cardTop: cardRect.top - trackRect.top,
          cardBottom: cardRect.bottom - trackRect.top
        }
      })
    } else {
      dragMetrics = []
    }

    const rect = dragCardEl.getBoundingClientRect()
    dragGhostHeight = rect.height
    const ghost = dragCardEl.cloneNode(true) as HTMLElement
    ghost.classList.add('pipeline-node--ghost')
    ghost.setAttribute('aria-hidden', 'true')
    ghost.querySelectorAll('[id]').forEach((el) => el.removeAttribute('id'))
    ghost.style.width = `${rect.width}px`
    ghost.style.height = `${rect.height}px`
    ghost.style.transform = `translate3d(${rect.left}px, ${rect.top}px, 0)`
    document.body.appendChild(ghost)
    dragGhostEl = ghost

    updateDropPreview(dragLastY)
    dragRaf = requestAnimationFrame(dragFrame)
  }

  function dragFrame(): void {
    if (!dragActive) return
    autoScrollList()
    updateDropPreview(dragLastY)
    moveGhost()
    dragRaf = requestAnimationFrame(dragFrame)
  }

  // 指针靠近列表上下边缘时自动滚动，避免模块较多时无法拖到可视区之外。
  function autoScrollList(): void {
    const list = listRef.value
    if (!list) return
    const rect = list.getBoundingClientRect()
    if (dragLastX < rect.left - 40 || dragLastX > rect.right + 40) return
    if (dragLastY < rect.top - 40 || dragLastY > rect.bottom + 40) return
    const edge = 36
    let delta = 0
    if (dragLastY < rect.top + edge) {
      const ratio = Math.min((rect.top + edge - dragLastY) / edge, 1)
      delta = -Math.ceil(ratio * 12)
    } else if (dragLastY > rect.bottom - edge) {
      const ratio = Math.min((dragLastY - (rect.bottom - edge)) / edge, 1)
      delta = Math.ceil(ratio * 12)
    }
    if (!delta) return
    const max = list.scrollHeight - list.clientHeight
    const next = Math.min(Math.max(list.scrollTop + delta, 0), max)
    if (next !== list.scrollTop) list.scrollTop = next
  }

  // 以拖动卡片的前缘作为插入光标：
  // 向上拖时，上边缘碰到上方卡片的下边缘就触发让位；
  // 向下拖时，下边缘越过下方卡片的下边缘才触发让位。
  function updateDropPreview(pointerY: number): void {
    const track = dragTrackEl
    if (!track || dragMetrics.length === 0 || dragFrom < 1) return

    const from = dragFrom
    const own = dragMetrics[from]
    if (!own) return

    const trackTop = track.getBoundingClientRect().top
    const ghostTop = pointerY - dragGrabY - trackTop
    const ghostBottom = ghostTop + dragGhostHeight

    let insertAt = from
    if (ghostTop <= own.cardTop) {
      // 向上移动：上边缘碰到上方卡片的下边缘时，插入到它前面，该卡片下移。
      for (let i = 1; i < dragMetrics.length; i += 1) {
        if (ghostTop <= dragMetrics[i].cardBottom) {
          insertAt = i
          break
        }
      }
    } else {
      // 向下移动：下边缘越过某张卡片的下边缘时，插入到它后面，该卡片上移。
      for (let i = from; i < dragMetrics.length; i += 1) {
        if (ghostBottom > dragMetrics[i].cardBottom) {
          insertAt = i + 1
        } else {
          break
        }
      }
    }

    // “申请证书”节点固定在首位，只能把其他模块插入到它后面。
    insertAt = Math.max(1, Math.min(insertAt, dragMetrics.length))
    if (insertAt === dragInsertIndex) return
    dragInsertIndex = insertAt

    const targetIndex = insertAt > from ? insertAt - 1 : insertAt
    if (targetIndex === from) {
      itemShifts.value = {}
      return
    }

    const ids = dragMetrics.map((metric) => metric.id)
    const finalIds = ids.filter((_, index) => index !== from)
    finalIds.splice(targetIndex, 0, ids[from])
    const metricById = new Map(dragMetrics.map((metric) => [metric.id, metric]))

    let top = 0
    const shifts: Record<string, number> = {}
    for (const id of finalIds) {
      const metric = metricById.get(id)
      if (!metric) continue
      const shift = top - metric.top
      if (shift) shifts[id] = shift
      top += metric.height
    }
    itemShifts.value = shifts
  }

  function moveGhost(): void {
    if (!dragGhostEl) return
    const x = dragLastX - dragGrabX
    const y = dragLastY - dragGrabY
    dragGhostEl.style.transform = `translate3d(${x}px, ${y}px, 0) scale(1.02)`
  }

  function onPointerUp(event: PointerEvent): void {
    if (event.pointerId !== dragPointerId) return
    if (dragActive) {
      dragLastX = event.clientX
      dragLastY = event.clientY
      updateDropPreview(dragLastY)
    }
    const from = dragFrom
    const insertAt = dragInsertIndex
    const wasActive = dragActive
    if (!wasActive) {
      stopDrag()
      return
    }
    // 拖动结束后浏览器仍可能补发一次 click，避免误切换右侧配置。
    suppressClick = true
    window.setTimeout(() => {
      suppressClick = false
    }, 60)
    if (from < 1 || insertAt < 1) {
      stopDrag()
      return
    }
    const target = insertAt > from ? insertAt - 1 : insertAt
    if (target === from) {
      stopDrag()
      return
    }
    // 提交顺序的这一帧关闭 transform 过渡。拖动过程中卡片已经被预览平移到目标位置，
    // 如果此时再让 CSS 从旧 transform 补间到新布局，卡片会先跳一下再滑回来，看起来像卡顿。
    settling.value = true
    stopDrag()
    const [node] = form.pipeline.splice(from, 1)
    form.pipeline.splice(target, 0, node)
    selectedNodeId.value = node.id
    void nextTick(() => {
      settling.value = false
    })
  }

  function onPointerCancel(event: PointerEvent): void {
    if (event.pointerId !== dragPointerId) return
    stopDrag()
  }

  function stopDrag(): void {
    if (dragRaf) {
      cancelAnimationFrame(dragRaf)
      dragRaf = 0
    }
    dragGhostEl?.remove()
    dragGhostEl = null
    dragCardEl = null
    dragTrackEl = null
    dragMetrics = []
    dragInsertIndex = -1
    dragGhostHeight = 0
    dragActive = false
    dragFrom = -1
    dragNodeId = ''
    dragPointerId = -1
    draggingId.value = ''
    itemShifts.value = {}
    document.body.classList.remove('pipeline-dragging')
    window.removeEventListener('pointermove', onPointerMove)
    window.removeEventListener('pointerup', onPointerUp)
    window.removeEventListener('pointercancel', onPointerCancel)
  }

  onUnmounted(stopDrag)

  return {
    draggingId,
    itemShifts,
    settling,
    itemShiftStyle,
    selectNode,
    onHandlePointerDown,
    stopDrag
  }
}
