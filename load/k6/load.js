import http from 'k6/http';
import { check, sleep } from 'k6';
import { Rate, Trend } from 'k6/metrics';

const errorRate = new Rate('errors');
const apiLatency = new Trend('api_latency');

export const options = {
  stages: [
    { duration: '2m', target: 50 },
    { duration: '5m', target: 200 },
    { duration: '2m', target: 500 },
    { duration: '5m', target: 500 },
    { duration: '2m', target: 0 },
  ],
  thresholds: {
    http_req_duration: ['p(95)<400'],
    errors: ['rate<0.01'],
  },
};

const BASE = __ENV.BASE_URL || 'http://127.0.0.1:8787';

export default function () {
  const list = http.get(`${BASE}/api/readyz`);
  check(list, { 'readyz 200': (r) => r.status === 200 });
  errorRate.add(list.status !== 200);
  apiLatency.add(list.timings.duration);
  sleep(Math.random() * 2);
}
