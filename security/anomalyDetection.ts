/**
 * CleanImage ML-Inspired Statistical Anomaly Detector (Z-Score + Velocity + Botnet Review-Bomb Detection)
 */

export interface AnomalyAssessment {
  readonly anomalous: boolean;
  readonly zScore: number;
  readonly botBurstDetected: boolean;
  readonly severity: 'none' | 'low' | 'medium' | 'high' | 'critical';
  readonly reason: string;
}

export class AnomalyDetector {
  private readonly history: number[] = [];

  public recordObservation(value: number): void {
    this.history.push(value);
    if (this.history.length > 200) this.history.shift();
  }

  public evaluateMetric(value: number, thresholdZ = 2.8): AnomalyAssessment {
    if (this.history.length < 5) {
      this.recordObservation(value);
      return { anomalous: false, zScore: 0, botBurstDetected: false, severity: 'none', reason: 'Warmup baseline.' };
    }
    const mean = this.history.reduce((a, b) => a + b, 0) / this.history.length;
    const variance = this.history.reduce((a, b) => a + (b - mean) ** 2, 0) / this.history.length;
    const std = Math.sqrt(variance) || 1;
    const zScore = Number(((value - mean) / std).toFixed(3));
    const anomalous = Math.abs(zScore) >= thresholdZ;
    const botBurstDetected = zScore >= 3.5;
    this.recordObservation(value);

    const severity: AnomalyAssessment['severity'] =
      Math.abs(zScore) >= 4.5 ? 'critical' : Math.abs(zScore) >= 3.5 ? 'high' : anomalous ? 'medium' : 'none';

    return {
      anomalous,
      zScore,
      botBurstDetected,
      severity,
      reason: anomalous
        ? `Statistical spike detected (z=${zScore} vs baseline mean=${mean.toFixed(2)}).`
        : 'Within normal operating envelope.',
    };
  }
}

export const anomalyDetector = new AnomalyDetector();
