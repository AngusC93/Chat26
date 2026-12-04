import {
  ChangeDetectionStrategy,
  Component,
  DestroyRef,
  ElementRef,
  afterNextRender,
  computed,
  inject,
  input,
  signal,
} from '@angular/core';

export interface ChartSeries {
  name: string;
  values: number[];
  /** Categorical slot (1-3): fixed per series, never by rank. */
  slot: 1 | 2 | 3;
}

const PAD = { top: 12, right: 16, bottom: 28, left: 56 };

/** Rounds a step up to 1, 2, 2.5 or 5 times a power of ten. */
function niceStep(raw: number): number {
  if (raw <= 0 || !isFinite(raw)) return 1;
  const p = Math.pow(10, Math.floor(Math.log10(raw)));
  const m = raw / p;
  return (m <= 1 ? 1 : m <= 2 ? 2 : m <= 2.5 ? 2.5 : m <= 5 ? 5 : 10) * p;
}

const clock = new Intl.DateTimeFormat(undefined, {
  hour: '2-digit',
  minute: '2-digit',
  second: '2-digit',
});

/**
 * A time-series line chart in SVG: one y axis, 2px lines, a crosshair and
 * tooltip listing every series (pointer and arrow keys), a legend for two or
 * more series, and a table view.
 */
@Component({
  selector: 'ds-line-chart',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="bar">
      @if (series().length > 1) {
        <ul class="legend" aria-label="Legend">
          @for (s of series(); track s.name) {
            <li><span class="key" [style.background]="color(s.slot)"></span>{{ s.name }}</li>
          }
        </ul>
      }
      <button
        type="button"
        class="view"
        (click)="showTable.set(!showTable())"
        [attr.aria-pressed]="showTable()"
      >
        <span class="material-symbols-outlined" aria-hidden="true">{{
          showTable() ? 'show_chart' : 'table'
        }}</span>
        {{ showTable() ? 'Chart' : 'Table' }}
      </button>
    </div>

    @if (showTable()) {
      <div class="table-wrap">
        <table class="ds-table">
          <caption class="ds-sr-only">
            {{
              label()
            }}
          </caption>
          <thead>
            <tr>
              <th>Time</th>
              @for (s of series(); track s.name) {
                <th>{{ s.name }}</th>
              }
            </tr>
          </thead>
          <tbody>
            @for (i of tableRows(); track i) {
              <tr>
                <td>{{ time(times()[i]) }}</td>
                @for (s of series(); track s.name) {
                  <td>{{ format()(s.values[i]) }}</td>
                }
              </tr>
            }
          </tbody>
        </table>
      </div>
    } @else {
      <div class="plot" [style.height.px]="height()">
        <svg [attr.width]="width()" [attr.height]="height()" role="img" [attr.aria-label]="label()">
          @for (t of geo().yTicks; track t.v) {
            <line
              class="grid"
              [attr.x1]="pad.left"
              [attr.x2]="width() - pad.right"
              [attr.y1]="t.y"
              [attr.y2]="t.y"
            />
            <text
              class="tick"
              [attr.x]="pad.left - 8"
              [attr.y]="t.y"
              text-anchor="end"
              dominant-baseline="middle"
            >
              {{ format()(t.v) }}
            </text>
          }
          <line
            class="axis"
            [attr.x1]="pad.left"
            [attr.x2]="width() - pad.right"
            [attr.y1]="geo().y0"
            [attr.y2]="geo().y0"
          />
          @for (t of geo().xTicks; track t.x) {
            <text class="tick" [attr.x]="t.x" [attr.y]="geo().y0 + 18" text-anchor="middle">
              {{ t.label }}
            </text>
          }
          @for (p of geo().paths; track p.name) {
            @if (area() && series().length === 1) {
              <path class="area" [attr.d]="p.area" [style.fill]="color(p.slot)" />
            }
            <path class="line" [attr.d]="p.line" [style.stroke]="color(p.slot)" />
          }
          @if (hover(); as h) {
            <line
              class="crosshair"
              [attr.x1]="h.x"
              [attr.x2]="h.x"
              [attr.y1]="pad.top"
              [attr.y2]="geo().y0"
            />
            @for (d of h.dots; track d.name) {
              @if (d.y === d.y) {
                <circle
                  class="dot"
                  [attr.cx]="h.x"
                  [attr.cy]="d.y"
                  r="4"
                  [style.fill]="color(d.slot)"
                />
              }
            }
          }
        </svg>
        <div
          class="hit"
          tabindex="0"
          role="application"
          [attr.aria-label]="label() + '. Use the arrow keys to read values.'"
          (pointermove)="onPointer($event)"
          (pointerleave)="hoverIndex.set(-1)"
          (keydown)="onKey($event)"
          (blur)="hoverIndex.set(-1)"
          [style.left.px]="pad.left"
          [style.right.px]="pad.right"
          [style.top.px]="pad.top"
          [style.bottom.px]="pad.bottom"
        ></div>
        @if (hover(); as h) {
          <div
            class="tooltip"
            [class.left]="h.x > width() * 0.6"
            [style.left.px]="h.x"
            [style.top.px]="pad.top"
            role="status"
          >
            <div class="when">{{ h.time }}</div>
            @for (d of h.dots; track d.name) {
              <div class="row">
                <span class="lkey" [style.background]="color(d.slot)"></span
                ><strong>{{ d.value }}</strong
                ><span class="name">{{ d.name }}</span>
              </div>
            }
          </div>
        }
      </div>
    }
  `,
  styles: `
    :host {
      display: block;
      position: relative;
    }
    .bar {
      display: flex;
      align-items: center;
      gap: var(--ds-space-4);
      min-height: 32px;
      margin-bottom: var(--ds-space-2);
    }
    .legend {
      display: flex;
      flex-wrap: wrap;
      gap: var(--ds-space-4);
      list-style: none;
      margin: 0;
      padding: 0;
      font: var(--mat-sys-body-small);
      color: var(--ds-text-2);
    }
    .legend li {
      display: inline-flex;
      align-items: center;
      gap: 6px;
    }
    .key {
      width: 14px;
      height: 2px;
      border-radius: 1px;
      display: inline-block;
    }
    .view {
      margin-left: auto;
      display: inline-flex;
      align-items: center;
      gap: 4px;
      border: 1px solid var(--ds-border);
      background: transparent;
      color: var(--ds-text-2);
      border-radius: 999px;
      padding: 2px 10px;
      font: var(--mat-sys-label-medium);
      cursor: pointer;
    }
    .view:hover {
      background: color-mix(in srgb, var(--ds-text) 6%, transparent);
    }
    .view .material-symbols-outlined {
      font-size: 16px;
    }
    .plot {
      position: relative;
    }
    svg {
      display: block;
      overflow: visible;
    }
    .grid {
      stroke: var(--ds-grid);
      stroke-width: 1;
    }
    .axis {
      stroke: var(--ds-axis);
      stroke-width: 1;
    }
    .tick {
      fill: var(--ds-text-2);
      font: 11px var(--ds-font);
      font-variant-numeric: tabular-nums;
    }
    .line {
      fill: none;
      stroke-width: 2;
      stroke-linejoin: round;
      stroke-linecap: round;
    }
    .area {
      opacity: 0.1;
    }
    .crosshair {
      stroke: var(--ds-axis);
      stroke-width: 1;
    }
    .dot {
      stroke: var(--ds-surface);
      stroke-width: 2;
    }
    .hit {
      position: absolute;
      cursor: crosshair;
      outline-offset: 4px;
      border-radius: 4px;
    }
    .tooltip {
      position: absolute;
      pointer-events: none;
      transform: translateX(12px);
      background: var(--ds-surface-raised);
      border: 1px solid var(--ds-border);
      border-radius: var(--ds-radius-sm);
      box-shadow: var(--mat-sys-level2);
      padding: 8px 10px;
      font: var(--mat-sys-body-small);
      white-space: nowrap;
      z-index: 2;
    }
    .tooltip.left {
      transform: translateX(calc(-100% - 12px));
    }
    .when {
      color: var(--ds-text-2);
      margin-bottom: 4px;
    }
    .row {
      display: flex;
      align-items: center;
      gap: 8px;
      font-variant-numeric: tabular-nums;
    }
    .row strong {
      font-weight: 600;
    }
    .row .name {
      color: var(--ds-text-2);
    }
    .lkey {
      width: 12px;
      height: 2px;
      border-radius: 1px;
    }
    .table-wrap {
      max-height: 260px;
      overflow: auto;
    }
  `,
})
export class LineChart {
  readonly label = input.required<string>();
  readonly times = input.required<number[]>();
  readonly series = input.required<ChartSeries[]>();
  readonly format = input<(v: number) => string>((v) => String(v));
  readonly height = input(220);
  /** A 10% wash under a single series. Missing values are NaN. */
  readonly area = input(false);
  /** Lower bound for the y-axis maximum, so a quiet server does not draw noise as cliffs. */
  readonly minMax = input(1);

  protected readonly pad = PAD;
  protected readonly width = signal(600);
  protected readonly showTable = signal(false);
  protected readonly hoverIndex = signal(-1);

  constructor() {
    const el = inject(ElementRef<HTMLElement>).nativeElement as HTMLElement;
    const destroy = inject(DestroyRef);
    afterNextRender(() => {
      const ro = new ResizeObserver(([e]) =>
        this.width.set(Math.max(240, Math.floor(e.contentRect.width))),
      );
      ro.observe(el);
      destroy.onDestroy(() => ro.disconnect());
    });
  }

  protected color(slot: number): string {
    return `var(--ds-series-${slot})`;
  }

  protected time(t: number): string {
    return clock.format(t);
  }

  protected readonly geo = computed(() => {
    const w = this.width(),
      h = this.height(),
      ts = this.times(),
      ss = this.series();
    const x0 = PAD.left,
      x1 = w - PAD.right,
      y0 = h - PAD.bottom,
      y1 = PAD.top;
    let max = this.minMax();
    for (const s of ss) for (const v of s.values) if (isFinite(v) && v > max) max = v;
    const step = niceStep(max / 4);
    const top = Math.ceil(max / step) * step;
    const n = ts.length;
    const tMin = n ? ts[0] : 0,
      tMax = n ? ts[n - 1] : 1;
    const sx = (t: number) => (tMax === tMin ? x1 : x0 + ((t - tMin) / (tMax - tMin)) * (x1 - x0));
    const sy = (v: number) => y0 - (Math.max(0, v) / top) * (y0 - y1);
    const yTicks = [];
    for (let v = 0; v <= top + step / 2; v += step) yTicks.push({ v, y: sy(v) });
    const xTicks = [];
    if (n > 1) {
      const count = Math.max(2, Math.min(5, Math.floor((x1 - x0) / 110)));
      for (let i = 0; i < count; i++) {
        const t = tMin + ((tMax - tMin) * i) / (count - 1);
        xTicks.push({ x: sx(t), label: clock.format(t) });
      }
    }
    const paths = ss.map((s) => {
      // Missing values (NaN) break the line rather than drawing a false zero.
      let line = '';
      let pen = false;
      s.values.forEach((v, i) => {
        if (!isFinite(v)) {
          pen = false;
          return;
        }
        line += `${pen ? 'L' : 'M'}${sx(ts[i]).toFixed(1)},${sy(v).toFixed(1)}`;
        pen = true;
      });
      const area = n
        ? `${line}L${sx(ts[n - 1]).toFixed(1)},${y0}L${sx(ts[0]).toFixed(1)},${y0}Z`
        : '';
      return { name: s.name, slot: s.slot, line, area };
    });
    return { yTicks, xTicks, paths, y0, sx, sy };
  });

  protected readonly hover = computed(() => {
    const i = this.hoverIndex(),
      ts = this.times();
    if (i < 0 || i >= ts.length) return null;
    const g = this.geo(),
      x = g.sx(ts[i]);
    const dots = this.series().map((s) => ({
      name: s.name,
      slot: s.slot,
      y: g.sy(s.values[i]),
      value: this.format()(s.values[i]),
    }));
    return { x, time: clock.format(ts[i]), dots };
  });

  protected readonly tableRows = computed(() => {
    const n = this.times().length;
    return Array.from({ length: Math.min(n, 60) }, (_, k) => n - 1 - k); // newest first, last minute
  });

  protected onPointer(e: PointerEvent): void {
    const el = e.currentTarget as HTMLElement;
    const r = el.getBoundingClientRect();
    const ts = this.times();
    if (ts.length === 0) return;
    const frac = Math.min(1, Math.max(0, (e.clientX - r.left) / r.width));
    const t = ts[0] + frac * (ts[ts.length - 1] - ts[0]);
    let best = 0;
    for (let i = 1; i < ts.length; i++) if (Math.abs(ts[i] - t) < Math.abs(ts[best] - t)) best = i;
    this.hoverIndex.set(best);
  }

  protected onKey(e: KeyboardEvent): void {
    const n = this.times().length;
    if (!n) return;
    const cur = this.hoverIndex() < 0 ? n - 1 : this.hoverIndex();
    const next = { ArrowLeft: cur - 1, ArrowRight: cur + 1, Home: 0, End: n - 1 }[e.key];
    if (next === undefined) return;
    e.preventDefault();
    this.hoverIndex.set(Math.min(n - 1, Math.max(0, next)));
  }
}
