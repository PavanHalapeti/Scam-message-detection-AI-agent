import React, { useEffect, useRef } from 'react';
import {
  Chart,
  ArcElement,
  BarElement,
  LineElement,
  PointElement,
  CategoryScale,
  LinearScale,
  Tooltip,
  Legend,
  Filler,
  DoughnutController,
  BarController,
  LineController,
  type ChartConfiguration,
} from 'chart.js';
import type { ThemeMode } from '../types/security';

Chart.register(
  ArcElement,
  BarElement,
  LineElement,
  PointElement,
  CategoryScale,
  LinearScale,
  Tooltip,
  Legend,
  Filler,
  DoughnutController,
  BarController,
  LineController
);

interface BaseChartProps {
  theme: ThemeMode;
  height?: number;
  ariaLabel: string;
}

export const DoughnutChart: React.FC<
  BaseChartProps & {
    labels: string[];
    values: number[];
    colors: string[];
  }
> = ({ theme, height = 220, ariaLabel, labels, values, colors }) => {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const textColor = theme === 'dark' ? '#cbd5e1' : '#334155';
    const borderColor = theme === 'dark' ? '#111827' : '#ffffff';

    const config: ChartConfiguration<'doughnut'> = {
      type: 'doughnut',
      data: {
        labels,
        datasets: [
          {
            data: values,
            backgroundColor: colors,
            borderColor,
            borderWidth: 2,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        cutout: '66%',
        plugins: {
          legend: {
            position: 'bottom',
            labels: {
              color: textColor,
              boxWidth: 10,
              boxHeight: 10,
              padding: 14,
              font: { family: "'DM Sans', sans-serif", size: 12 },
            },
          },
        },
      },
    };

    const chart = new Chart(canvas, config);
    return () => chart.destroy();
  }, [theme, labels, values, colors]);

  return (
    <div style={{ height }} className="relative w-full">
      <canvas ref={canvasRef} aria-label={ariaLabel} role="img" />
    </div>
  );
};

export const BarChart: React.FC<
  BaseChartProps & {
    labels: string[];
    datasets: { label: string; data: number[]; backgroundColor: string | string[] }[];
    horizontal?: boolean;
    stacked?: boolean;
  }
> = ({ theme, height = 230, ariaLabel, labels, datasets, horizontal = false, stacked = false }) => {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const textColor = theme === 'dark' ? '#94a3b8' : '#475569';
    const gridColor = theme === 'dark' ? 'rgba(148, 163, 184, 0.12)' : 'rgba(15, 23, 42, 0.08)';

    const config: ChartConfiguration<'bar'> = {
      type: 'bar',
      data: {
        labels,
        datasets: datasets.map((d) => ({
          ...d,
          borderRadius: 4,
          maxBarThickness: 28,
        })),
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        indexAxis: horizontal ? 'y' : 'x',
        scales: {
          x: {
            stacked,
            grid: { color: horizontal ? gridColor : 'transparent' },
            ticks: { color: textColor, precision: 0, font: { family: "'JetBrains Mono', monospace", size: 11 } },
          },
          y: {
            stacked,
            beginAtZero: true,
            grid: { color: horizontal ? 'transparent' : gridColor },
            ticks: { color: textColor, precision: 0, font: { family: "'DM Sans', sans-serif", size: 11 } },
          },
        },
        plugins: {
          legend: {
            display: datasets.length > 1,
            position: 'bottom',
            labels: {
              color: textColor,
              boxWidth: 10,
              boxHeight: 10,
              font: { family: "'DM Sans', sans-serif", size: 12 },
            },
          },
        },
      },
    };

    const chart = new Chart(canvas, config);
    return () => chart.destroy();
  }, [theme, labels, datasets, horizontal, stacked]);

  return (
    <div style={{ height }} className="relative w-full">
      <canvas ref={canvasRef} aria-label={ariaLabel} role="img" />
    </div>
  );
};

export const LineChart: React.FC<
  BaseChartProps & {
    labels: string[];
    values: number[];
    datasetLabel: string;
  }
> = ({ theme, height = 220, ariaLabel, labels, values, datasetLabel }) => {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const textColor = theme === 'dark' ? '#94a3b8' : '#475569';
    const gridColor = theme === 'dark' ? 'rgba(148, 163, 184, 0.12)' : 'rgba(15, 23, 42, 0.08)';

    const config: ChartConfiguration<'line'> = {
      type: 'line',
      data: {
        labels,
        datasets: [
          {
            label: datasetLabel,
            data: values,
            borderColor: '#2563eb',
            backgroundColor: theme === 'dark' ? 'rgba(37, 99, 235, 0.18)' : 'rgba(37, 99, 235, 0.10)',
            borderWidth: 2,
            fill: true,
            tension: 0.25,
            pointRadius: 3,
            pointHoverRadius: 5,
            pointBackgroundColor: '#2563eb',
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        scales: {
          x: {
            grid: { color: 'transparent' },
            ticks: { color: textColor, font: { family: "'JetBrains Mono', monospace", size: 11 } },
          },
          y: {
            beginAtZero: true,
            max: 100,
            grid: { color: gridColor },
            ticks: { color: textColor, font: { family: "'JetBrains Mono', monospace", size: 11 } },
          },
        },
        plugins: {
          legend: { display: false },
        },
      },
    };

    const chart = new Chart(canvas, config);
    return () => chart.destroy();
  }, [theme, labels, values, datasetLabel]);

  return (
    <div style={{ height }} className="relative w-full">
      <canvas ref={canvasRef} aria-label={ariaLabel} role="img" />
    </div>
  );
};
