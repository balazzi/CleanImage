export interface RegionEndpoint {
  readonly name: 'us-east' | 'eu-west' | 'ap-south';
  readonly endpointUrl: string;
  readonly priority: number;
}

export const CLEANIMAGE_REGIONS: readonly RegionEndpoint[] = [
  { name: 'us-east', endpointUrl: 'https://us-east-edge.cleanimage.app', priority: 1 },
  { name: 'eu-west', endpointUrl: 'https://eu-west-edge.cleanimage.app', priority: 2 },
  { name: 'ap-south', endpointUrl: 'https://ap-south-edge.cleanimage.app', priority: 3 },
];

export async function pickHealthyRegion(regions: readonly RegionEndpoint[] = CLEANIMAGE_REGIONS): Promise<RegionEndpoint> {
  const sorted = [...regions].sort((a, b) => a.priority - b.priority);
  for (const region of sorted) {
    try {
      const res = await fetch(`${region.endpointUrl}/api/v1/health`, {
        method: 'HEAD',
        signal: AbortSignal.timeout(2000),
      });
      if (res.ok || res.status === 401) return region;
    } catch {
      continue;
    }
  }
  throw new Error('No healthy CleanImage edge region reachable');
}
