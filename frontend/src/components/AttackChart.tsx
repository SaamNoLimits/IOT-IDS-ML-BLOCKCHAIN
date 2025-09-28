import React, { useEffect, useRef } from 'react';
import { Chart, ChartConfiguration } from 'chart.js/auto';

interface AttackChartProps {
  attackTypes: { [key: string]: number };
}

const AttackChart: React.FC<AttackChartProps> = ({ attackTypes }) => {
  const chartRef = useRef<HTMLCanvasElement>(null);
  const chartInstance = useRef<Chart | null>(null);

  useEffect(() => {
    if (chartRef.current) {
      const ctx = chartRef.current.getContext('2d');
      if (ctx) {
        // Destroy existing chart
        if (chartInstance.current) {
          chartInstance.current.destroy();
        }

        const labels = Object.keys(attackTypes);
        const data = Object.values(attackTypes);
        const colors = [
          '#ef4444', '#f97316', '#eab308', '#22c55e', 
          '#3b82f6', '#8b5cf6', '#ec4899', '#06b6d4'
        ];

        const config: ChartConfiguration = {
          type: 'doughnut',
          data: {
            labels: labels,
            datasets: [{
              data: data,
              backgroundColor: colors.slice(0, labels.length),
              borderWidth: 2,
              borderColor: '#ffffff'
            }]
          },
          options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
              legend: {
                position: 'bottom',
                labels: {
                  padding: 20,
                  usePointStyle: true
                }
              },
              tooltip: {
                callbacks: {
                  label: function(context) {
                    const label = context.label || '';
                    const value = context.parsed;
                    const total = context.dataset.data.reduce((a: number, b: number) => a + b, 0);
                    const percentage = ((value / total) * 100).toFixed(1);
                    return `${label}: ${value} (${percentage}%)`;
                  }
                }
              }
            }
          }
        };

        chartInstance.current = new Chart(ctx, config);
      }
    }

    return () => {
      if (chartInstance.current) {
        chartInstance.current.destroy();
      }
    };
  }, [attackTypes]);

  const exportChart = () => {
    if (chartInstance.current) {
      const url = chartInstance.current.toBase64Image();
      const link = document.createElement('a');
      link.download = 'attack-types-chart.png';
      link.href = url;
      link.click();
    }
  };

  return (
    <div className="chart-container">
      <div className="chart-header">
        <div className="chart-title">Attack Types Distribution</div>
        <div>
          <button className="btn btn-secondary" onClick={exportChart}>
            <i className="fas fa-download"></i>
            Export
          </button>
        </div>
      </div>
      <div style={{ position: 'relative', height: '400px' }}>
        <canvas ref={chartRef}></canvas>
      </div>
    </div>
  );
};

export default AttackChart;
