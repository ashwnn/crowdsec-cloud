import { useEffect, useRef, useState } from 'react';
import { init, use as registerCharts } from 'echarts/core';
import type { EChartsCoreOption } from 'echarts/core';
import { BarChart, PieChart, SankeyChart } from 'echarts/charts';
import { DataZoomComponent, GridComponent, TooltipComponent } from 'echarts/components';
import type { TooltipComponentOption } from 'echarts/components';
import { CanvasRenderer } from 'echarts/renderers';
import { z } from 'zod';
import type { Country } from './schema';
import { count } from './ui';
import { intervals, quantity } from './traffic';
import type { Traffic, Unit } from './traffic';

registerCharts([BarChart, PieChart, SankeyChart, DataZoomComponent, GridComponent, TooltipComponent, CanvasRenderer]);

const chartEvent = z.object({ seriesName: z.string() });
const zoomEvent = z.object({ start: z.number(), end: z.number() });
const palette = ['--chart', '--chart-2', '--chart-3', '--chart-4', '--chart-5', '--chart-6'];
const dates = new Intl.DateTimeFormat(undefined, { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' });
const axis = new Intl.DateTimeFormat(undefined, { hour: 'numeric', minute: '2-digit' });
type ChartOption = EChartsCoreOption & { tooltip?: TooltipComponentOption };

function Chart({ option, label, onClick, onZoom, height = 'chart-tall', themed }: {
  option: ChartOption; label: string; onClick?: (value: string) => void; onZoom?: (start: number, end: number) => void; height?: string;
  themed?: (color: (token: string) => string) => ChartOption;
}) {
  const container = useRef<HTMLDivElement>(null);
  const click = useRef(onClick), zoom = useRef(onZoom);
  useEffect(() => { click.current = onClick; zoom.current = onZoom; }, [onClick, onZoom]);
  useEffect(() => {
    const element = container.current;
    if (!element) return;
    const chart = init(element, undefined, { renderer: 'canvas' });
    function update() {
      const colors = getComputedStyle(element ?? document.documentElement);
      const color = (token: string) => colors.getPropertyValue(token).trim();
      const fontFamily = colors.fontFamily;
      chart.setOption({ animation: false, color: palette.map(color), textStyle: { color: color('--muted'), fontFamily },
        ...option, ...themed?.(color), tooltip: { ...option.tooltip, renderMode: 'richText', backgroundColor: color('--surface'),
          borderColor: color('--line'), textStyle: { color: color('--text'), fontFamily } } }, { notMerge: true });
    }
    update();
    chart.on('click', (event: unknown) => {
      const parsed = chartEvent.safeParse(event);
      if (parsed.success) click.current?.(parsed.data.seriesName);
    });
    chart.on('datazoom', (event: unknown) => {
      const parsed = zoomEvent.safeParse(event);
      if (parsed.success) zoom.current?.(parsed.data.start, parsed.data.end);
    });
    const resize = new ResizeObserver(() => chart.resize());
    resize.observe(element);
    const theme = new MutationObserver(update);
    theme.observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] });
    const media = matchMedia('(prefers-color-scheme: dark)');
    media.addEventListener('change', update);
    return () => { resize.disconnect(); theme.disconnect(); media.removeEventListener('change', update); chart.dispose(); };
  }, [option, themed]);
  return <div className={height} ref={container} role="img" aria-label={label} />;
}

type Point = { timestamp: number; scenario: string; count: number };
type Range = { start: number; end: number; step: number };

const compact = new Intl.NumberFormat(undefined, { notation: 'compact', maximumFractionDigits: 1 });

export function TrafficBars({ points, range, unit, label }: {
  points: { timestamp: number; value: number }[]; range: Traffic['range']; unit: Unit; label: string;
}) {
  const buckets = intervals(range, points);
  const daily = range.step === 86400;
  const format = new Intl.DateTimeFormat(undefined, { month: 'short', day: 'numeric', timeZone: 'UTC',
    ...daily ? {} : { hour: '2-digit', minute: '2-digit', hourCycle: 'h23' } });
  const missing = buckets.length - points.length;
  return <><Chart label={`${label}, ${points.length} of ${buckets.length} intervals reported`} option={{
    grid: { top: 20, right: 16, left: 12, bottom: 10, containLabel: true },
    tooltip: { trigger: 'axis', confine: true, valueFormatter: value => typeof value === 'number' && Number.isFinite(value) ? quantity(value, unit) : 'Not reported' },
    series: [{ name: label, type: 'bar', barMinHeight: 2, barMaxWidth: 36, itemStyle: { borderRadius: [3, 3, 0, 0] },
      data: buckets.map(p => p.value) }],
  }} themed={color => ({
    xAxis: { type: 'category', data: buckets.map(p => format.format(p.timestamp * 1000)),
      axisLabel: { color: color('--muted'), hideOverlap: true }, axisTick: { show: false }, axisLine: { lineStyle: { color: color('--line') } } },
    yAxis: { type: 'value', minInterval: 1, axisLabel: { color: color('--muted'),
      formatter: (n: number) => unit === 'byte' ? quantity(n, unit) : compact.format(n) }, splitLine: { lineStyle: { color: color('--line') } } },
  })} />
    <p className="chart-caption">{points.length} of {buckets.length} intervals reported{missing > 0 && ' · Gaps are not counted as zero'}</p>
  </>;
}

export function DailyBars({ points, label }: { points: { Day: number; Label: string; Value: number }[]; label: string }) {
  const day = 86400;
  const first = Math.min(...points.map(p => p.Day));
  const last = Math.max(...points.map(p => p.Day));
  const days = Number.isFinite(first) ? Array.from({ length: Math.min(91, (last - first) / day + 1) }, (_, i) => first + i * day) : [];
  const names = [...new Set(points.map(p => p.Label))];
  const indexed = new Map(points.map(p => [p.Label + ':' + p.Day, p.Value]));
  return <><Chart label={label} option={{
    grid: { top: 16, right: 16, left: 60, bottom: 34 },
    tooltip: { trigger: 'axis', confine: true },
    xAxis: { type: 'category', data: days.map(stamp => new Date(stamp * 1000).toISOString().slice(5, 10)) },
    series: names.map(name => ({ name, type: 'bar', stack: 'daily', barMaxWidth: 34, data: days.map(stamp => indexed.get(name + ':' + stamp) ?? 0) })),
  }} themed={color => ({ yAxis: { type: 'value', minInterval: 1, axisLabel: { color: color('--muted') }, splitLine: { lineStyle: { color: color('--line') } } } })} />
    <div className="chart-legend">{names.map((name, i) =>
      <div key={name}><span className={`series-${i % palette.length}`} /> {name}</div>)}</div></>;
}

export function AlertVolume({ points, range, onScenario, onRange }: {
  points: Point[]; range: Range; onScenario: (scenario: string) => void; onRange: (from: number, to: number) => void;
}) {
  const total = Math.ceil((range.end - range.start) / range.step);
  const timestamps = Array.from({ length: total }, (_, index) => range.start + index * range.step);
  const counts = new Map<string, Map<number, number>>();
  for (const { timestamp, scenario, count: hits } of points) {
    const series = counts.get(scenario) ?? new Map<number, number>();
    series.set(timestamp, hits);
    counts.set(scenario, series);
  }
  const option = {
    grid: { top: 15, right: 14, left: 44, bottom: 60 },
    tooltip: { trigger: 'axis', renderMode: 'richText', confine: true },
    xAxis: { type: 'category', data: timestamps.map(stamp => dates.format(stamp * 1000)),
      axisLabel: { formatter: (_: string, index: number) => {
        const time = timestamps[index];
        return time ? (range.step >= 86400 ? dates.format(time * 1000).split(',')[0] : axis.format(time * 1000)) : '';
      } } },
    dataZoom: [{ type: 'slider', bottom: 10, height: 22, realtime: false, showDetail: true, brushSelect: true }],
    series: Array.from(counts, ([name, data]) => ({ name, type: 'bar', stack: 'alerts', barMaxWidth: 20,
      data: timestamps.map(stamp => data.get(stamp) ?? 0) })),
  } satisfies ChartOption;
  return <><Chart option={option} label="Alerts over time, stacked by scenario. Use the range selector to zoom."
    themed={color => ({
      xAxis: { ...option.xAxis, axisLine: { lineStyle: { color: color('--line') } }, axisLabel: { ...option.xAxis.axisLabel, color: color('--muted') } },
      yAxis: { type: 'value', minInterval: 1, axisLabel: { color: color('--muted') }, splitLine: { lineStyle: { color: color('--line') } } },
      dataZoom: [{ ...option.dataZoom[0], backgroundColor: color('--soft'), borderColor: color('--line'),
        fillerColor: color('--accent-soft'), handleStyle: { color: color('--chart'), borderColor: color('--chart') },
        moveHandleStyle: { color: color('--chart') }, dataBackground: { lineStyle: { color: color('--chart') }, areaStyle: { color: color('--accent-soft') } },
        selectedDataBackground: { lineStyle: { color: color('--chart') }, areaStyle: { color: color('--accent-soft') } } }],
    })}
    onClick={onScenario} onZoom={(start, end) => {
      const from = timestamps[Math.round(start * (total - 1) / 100)];
      const to = timestamps[Math.round(end * (total - 1) / 100)];
      if (from !== undefined && to !== undefined) onRange(from, Math.min(to + range.step, range.end));
    }} />
    <div className="chart-legend">{Array.from(counts.keys(), (name, index) =>
      <button key={name} type="button" onClick={() => onScenario(name)}><span className={`series-${index % palette.length}`} />{name}</button>)}</div></>;
}

export function Origins({ parts }: { parts: { Name: string; Count: number }[] }) {
  return <div className="origin-chart"><Chart height="chart-donut" label="Active decisions and feed entries by origin" option={{
    tooltip: { trigger: 'item', renderMode: 'richText', confine: true },
    series: [{ type: 'pie', radius: ['53%', '78%'], label: { show: false },
      data: parts.map(({ Name, Count }) => ({ name: Name, value: Count })) }],
  }} /><dl className="origin-legend">{parts.map(({ Name, Count }, index) =>
    <div key={Name}><dt><span className={`series-${index % palette.length}`} />{Name}</dt><dd>{count.format(Count)}</dd></div>)}</dl></div>;
}

export function DeliveryFlow({ feeds, watchers, bouncers }: { feeds: number; watchers: number; bouncers: number }) {
  const links = [
    { source: 'Configured feeds', target: 'Private decisions', value: feeds },
    { source: 'Security engines', target: 'Private decisions', value: watchers },
    { source: 'Private decisions', target: 'Reported bouncers', value: bouncers },
  ].filter(link => link.value > 0);
  if (links.length === 0) return <p className="empty">No delivery paths have been reported yet.</p>;
  return <Chart height="chart-flow" label="Configured feeds and engines through the private decision stream to reported bouncers" option={{
    tooltip: { trigger: 'item', renderMode: 'richText', confine: true },
  }} themed={color => ({
    series: [{ type: 'sankey', draggable: false, nodeWidth: 11, nodeGap: 14, bottom: 18, top: 18, left: '7%', right: '23%',
      label: { color: color('--muted') }, emphasis: { focus: 'adjacency' },
      lineStyle: { color: 'gradient', opacity: 0.38, curveness: 0.5 },
      data: Array.from(new Set(links.flatMap(({ source, target }) => [source, target])), name => ({ name })), links }],
  })} />;
}

export function WorldMap({ countries }: { countries: Country[] }) {
  const [selected, select] = useState<string | null>(null);
  const location = countries.find(country => country.Code === selected);
  return <>
    <svg className="world" viewBox="0 0 720 296" width="720" height="296" role="img" aria-label="Reported alert sources by country">
      {countries.map(country => <path key={country.Code} d={country.Path} className={`geography level-${country.Level}`}
        onPointerEnter={() => select(country.Code)} onPointerLeave={() => select(null)}>
        <title>{country.Name}: {count.format(country.Count)} alerts</title>
      </path>)}
    </svg>
    <p className="map-caption" aria-live="polite">{location ? `${location.Name} · ${count.format(location.Count)} alerts` : 'Geography from source metadata reported by your engines.'}</p>
  </>;
}
