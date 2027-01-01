import http from 'k6/http';
import { check } from 'k6';

export const options = {
  stages: [
    { duration: '10s', target: 10 },
    { duration: '30s', target: 2000 },
    { duration: '30s', target: 10 },
  ],
};

const BASE = __ENV.BASE_URL || 'http://127.0.0.1:8787';

export default function () {
  const res = http.get(`${BASE}/healthz`);
  check(res, { 'survives spike (200 or 429)': (r) => r.status === 200 || r.status === 429 });
}
