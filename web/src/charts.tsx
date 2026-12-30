import { useEffect, useRef, useState } from 'react';
import { init, use as registerCharts } from 'echarts/core';
import type { EChartsCoreOption } from 'echarts/core';
import { BarChart, PieChart, SankeyChart } from 'echarts/charts';
import { AriaComponent, DataZoomComponent, GridComponent, LegendComponent, TooltipComponent } from 'echarts/components';
import type { TooltipComponentOption } from 'echarts/components';
import { CanvasRenderer } from 'echarts/renderers';
import { z } from 'zod';
import type { Country } from './schema';
import { count } from './ui';

registerCharts([BarChart, PieChart, SankeyChart, AriaComponent, DataZoomComponent, GridComponent, LegendComponent, TooltipComponent, CanvasRenderer]);

const chartEvent = z.object({ seriesName: z.string() });
const zoomEvent = z.object({ start: z.number(), end: z.number() });
const palette = ['#416ddd', '#79a7fb', '#315088', '#98b8d5', '#596c9c', '#b4c7e5'];
const dates = new Intl.DateTimeFormat(undefined, { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' });
const axis = new Intl.DateTimeFormat(undefined, { hour: 'numeric', minute: '2-digit' });
type ChartOption = EChartsCoreOption & { tooltip?: TooltipComponentOption };

export function Chart({ option, label, onClick, onZoom, height = 'chart-tall' }: {
  option: ChartOption; label: string; onClick?: (value: string) => void; onZoom?: (start: number, end: number) => void; height?: string;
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
      chart.setOption({ animation: false, color: palette, textStyle: { color: colors.getPropertyValue('--muted').trim() },
        ...option, tooltip: { ...option.tooltip, renderMode: 'richText', backgroundColor: colors.getPropertyValue('--surface').trim(),
          borderColor: colors.getPropertyValue('--line').trim(), textStyle: { color: colors.getPropertyValue('--text').trim() } } }, { notMerge: true });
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
  }, [option]);
  return <div className={height} ref={container} role="img" aria-label={label} />;
}

type Point = { timestamp: number; scenario: string; count: number };
type Range = { start: number; end: number; step: number };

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
  const option: ChartOption = {
    grid: { top: 15, right: 14, left: 44, bottom: 60 },
    tooltip: { trigger: 'axis', renderMode: 'richText', confine: true },
    xAxis: { type: 'category', data: timestamps.map(stamp => dates.format(stamp * 1000)),
      axisLabel: { formatter: (_: string, index: number) => {
        const time = timestamps[index];
        return time ? (range.step >= 86400 ? dates.format(time * 1000).split(',')[0] : axis.format(time * 1000)) : '';
      } } },
    yAxis: { type: 'value', minInterval: 1, splitLine: { lineStyle: { color: '#8d96a52b' } } },
    dataZoom: [{ type: 'slider', bottom: 10, height: 18, showDetail: false, brushSelect: true }],
    series: Array.from(counts, ([name, data]) => ({ name, type: 'bar', stack: 'alerts', barMaxWidth: 20,
      data: timestamps.map(stamp => data.get(stamp) ?? 0) })),
  };
  return <><Chart option={option} label="Alerts over time, stacked by scenario. Use the range selector to zoom."
    onClick={onScenario} onZoom={(start, end) => {
      const from = timestamps[Math.floor(start * (total - 1) / 100)];
      const to = timestamps[Math.floor(end * (total - 1) / 100)];
      if (from !== undefined && to !== undefined) onRange(from, Math.min(to + range.step, range.end));
    }} />
    <div className="chart-legend">{Array.from(counts.keys(), (name, index) =>
      <button key={name} type="button" onClick={() => onScenario(name)}><span style={{ backgroundColor: palette[index % palette.length] }} />{name}</button>)}</div></>;
}

export function Origins({ parts }: { parts: { Name: string; Count: number }[] }) {
  return <div className="origin-chart"><Chart height="chart-donut" label="Active decisions and feed entries by origin" option={{
    tooltip: { trigger: 'item', renderMode: 'richText', confine: true },
    series: [{ type: 'pie', radius: ['53%', '78%'], label: { show: false },
      data: parts.map(({ Name, Count }) => ({ name: Name, value: Count })) }],
  }} /><dl className="origin-legend">{parts.map(({ Name, Count }, index) =>
    <div key={Name}><dt><span style={{ backgroundColor: palette[index] }} />{Name}</dt><dd>{count.format(Count)}</dd></div>)}</dl></div>;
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
    series: [{ type: 'sankey', draggable: false, nodeWidth: 11, nodeGap: 14, bottom: 18, top: 18, left: '7%', right: '23%',
      label: { color: '#73839a' }, emphasis: { focus: 'adjacency' },
      lineStyle: { color: 'gradient', opacity: 0.38, curveness: 0.5 },
      data: Array.from(new Set(links.flatMap(({ source, target }) => [source, target])), name => ({ name })), links }],
  }} />;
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
