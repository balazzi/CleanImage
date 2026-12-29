/**
 * CleanImage Zero-Dependency Prometheus-Compatible Security Metrics
 */

const MAX_METRIC_SERIES = 2048;

function sanitizeMetricName(name: string): string {
  const cleaned = String(name || 'unnamed').replace(/[^a-zA-Z0-9_:]/g, '_');
  return /^[a-zA-Z_:]/.test(cleaned) ? cleaned.slice(0, 128) : `m_${cleaned.slice(0, 126)}`;
}

export class MetricsRegistry {
  private readonly counters = new Map<string, number>();
  private readonly gauges = new Map<string, number>();
  private readonly histograms = new Map<string, number[]>();

  public inc(name: string, value = 1): void {
    const safe = sanitizeMetricName(name);
    if (!this.counters.has(safe) && this.counters.size >= MAX_METRIC_SERIES) return;
    this.counters.set(safe, (this.counters.get(safe) ?? 0) + value);
  }

  public setGauge(name: string, value: number): void {
    const safe = sanitizeMetricName(name);
    if (!this.gauges.has(safe) && this.gauges.size >= MAX_METRIC_SERIES) return;
    this.gauges.set(safe, value);
  }

  public observe(name: string, value: number): void {
    const safe = sanitizeMetricName(name);
    if (!this.histograms.has(safe) && this.histograms.size >= MAX_METRIC_SERIES) return;
    const arr = this.histograms.get(safe) ?? [];
    arr.push(value);
    if (arr.length > 1000) arr.shift();
    this.histograms.set(safe, arr);
  }

  public getSnapshot(): {
    counters: Record<string, number>;
    gauges: Record<string, number>;
    histograms: Record<string, { count: number; avg: number; max: number }>;
  } {
    const hist: Record<string, { count: number; avg: number; max: number }> = {};
    for (const [k, vals] of this.histograms.entries()) {
      const sum = vals.reduce((a, b) => a + b, 0);
      hist[k] = {
        count: vals.length,
        avg: vals.length ? Number((sum / vals.length).toFixed(3)) : 0,
        max: vals.length ? Math.max(...vals) : 0,
      };
    }
    return {
      counters: Object.fromEntries(this.counters.entries()),
      gauges: Object.fromEntries(this.gauges.entries()),
      histograms: hist,
    };
  }

  public toPrometheusText(): string {
    const lines: string[] = [];
    for (const [name, value] of this.counters.entries()) {
      lines.push(`# TYPE cleanimage_${name} counter`);
      lines.push(`cleanimage_${name} ${value}`);
    }
    for (const [name, value] of this.gauges.entries()) {
      lines.push(`# TYPE cleanimage_${name} gauge`);
      lines.push(`cleanimage_${name} ${value}`);
    }
    for (const [name, vals] of this.histograms.entries()) {
      const sum = vals.reduce((a, b) => a + b, 0);
      lines.push(`# TYPE cleanimage_${name}_sum summary`);
      lines.push(`cleanimage_${name}_sum ${sum.toFixed(4)}`);
      lines.push(`cleanimage_${name}_count ${vals.length}`);
    }
    return `${lines.join('\n')}\n`;
  }
}

export const securityMetrics = new MetricsRegistry();
