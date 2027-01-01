import http from 'k6/http';
import { check, sleep } from 'k6';

export const options = {
  vus: 100,
  duration: '2h',
  thresholds: {
    http_req_duration: ['p(95)<500'],
    http_req_failed: ['rate<0.01'],
  },
};

const BASE = __ENV.BASE_URL || 'http://127.0.0.1:8787';

export default function () {
  const res = http.get(`${BASE}/api/health`);
  check(res, { 'soak health 200': (r) => r.status === 200 });
  sleep(2);
}
