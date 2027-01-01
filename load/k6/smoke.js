import http from 'k6/http';
import { check, sleep } from 'k6';

export const options = {
  vus: 5,
  duration: '30s',
  thresholds: {
    http_req_duration: ['p(95)<250'],
    http_req_failed: ['rate<0.01'],
  },
};

const BASE = __ENV.BASE_URL || 'http://127.0.0.1:8787';

export default function () {
  const res = http.get(`${BASE}/api/health`);
  check(res, { 'health status 200': (r) => r.status === 200 });
  sleep(1);
}
