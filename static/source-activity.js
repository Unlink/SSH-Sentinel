'use strict';
document.addEventListener('DOMContentLoaded', () => {
  const canvas = document.getElementById('source-activity-chart');
  const source = document.getElementById('source-activity-data');
  const status = document.getElementById('source-chart-status');
  if (!canvas || !source) return;
  try {
    if (!window.Chart) throw new Error('Chart unavailable');
    const points = JSON.parse(source.textContent);
    const series = [['connections','Connections','#73e2ba'],['attempts','Sign-in attempts','#d8af70'],
                    ['commands','Commands','#80b8eb'],['forwardings','Virtual tunnels','#ba9ae7']];
    new Chart(canvas, {type: 'line', data: {
      labels: points.map(row => row.time.replace('T',' ') + (canvas.dataset.days === '1' ? ':00' : '')),
      datasets: series.map(([key,label,color]) => ({label, data: points.map(row => row[key]),
        borderColor: color, backgroundColor: color, borderWidth: 2, pointRadius: 2, tension: .2}))
    }, options: {responsive: true, maintainAspectRatio: false, animation: false,
      interaction: {intersect: false, mode: 'index'},
      plugins: {legend: {labels: {color: '#91a398', boxWidth: 12, font: {size: 11}}}},
      scales: {x: {grid: {color: '#ffffff07'}, ticks: {color: '#91a398', maxTicksLimit: 8}},
               y: {beginAtZero: true, grid: {color: '#ffffff09'}, ticks: {color: '#91a398', precision: 0}}}}
    });
  } catch (_) {
    status.textContent = 'Chart unavailable. Use View chart data below.';
  }
});
