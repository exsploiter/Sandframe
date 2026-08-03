import { FullReport, HeatmapData, JobMeta, OverviewStats, SampleMeta } from './types';

const API_BASE = '/api/v1';

let authToken: string | null = localStorage.getItem('sandframe_token');

export function setAuthToken(token: string | null) {
  authToken = token;
  if (token) {
    localStorage.setItem('sandframe_token', token);
  } else {
    localStorage.removeItem('sandframe_token');
  }
}

export function getAuthToken(): string | null {
  return authToken;
}

async function request<T>(endpoint: string, options: RequestInit = {}): Promise<T> {
  const headers: Record<string, string> = {
    ...(options.headers as Record<string, string>),
  };

  if (authToken) {
    headers['Authorization'] = `Bearer ${authToken}`;
  }

  const response = await fetch(`${API_BASE}${endpoint}`, {
    ...options,
    headers,
  });

  if (response.status === 401) {
    // If unauthorized, clear token
    setAuthToken(null);
  }

  if (!response.ok) {
    const errorData = await response.json().catch(() => ({ detail: response.statusText }));
    throw new Error(errorData.detail || 'API request failed');
  }

  return response.json();
}

export async function login(username: string, password: string): Promise<string> {
  const res = await fetch(`${API_BASE}/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username, password }),
  });

  if (!res.ok) {
    throw new Error('Invalid credentials');
  }

  const data = await res.json();
  setAuthToken(data.access_token);
  return data.access_token;
}

export async function uploadSample(file: File): Promise<any> {
  const formData = new FormData();
  formData.append('file', file);
  return request('/samples', {
    method: 'POST',
    body: formData,
  });
}

export async function submitUrl(url: string): Promise<any> {
  return request('/samples/url', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url }),
  });
}

export async function createJob(sha256: string, guestOs?: 'windows' | 'linux', executionSeconds = 180): Promise<JobMeta> {
  return request('/jobs', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      sample_sha256: sha256,
      guest_os: guestOs,
      execution_seconds: executionSeconds,
    }),
  });
}

export async function getJobStatus(jobId: string): Promise<JobMeta & { report_id?: string }> {
  return request(`/jobs/${jobId}`);
}

export async function listJobs(): Promise<any[]> {
  return request('/jobs');
}

export async function getReport(reportId: string): Promise<FullReport> {
  return request(`/reports/${reportId}`);
}

export async function searchReports(technique?: string, minScore?: number): Promise<any[]> {
  const params = new URLSearchParams();
  if (technique) params.append('technique', technique);
  if (minScore !== undefined) params.append('min_score', minScore.toString());
  return request(`/reports?${params.toString()}`);
}

export async function getHeatmap(): Promise<HeatmapData> {
  return request('/stats/heatmap');
}

export async function getOverviewStats(): Promise<OverviewStats> {
  return request('/stats/overview');
}
