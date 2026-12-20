import { CasesView } from '@/components/cases/CasesView';

export const metadata = {
  title: 'Cases',
};

// The /cases page must reflect the current state of the backend on every
// request; static prerendering and CDN caching previously caused stale mock
// data to be served when client-side hydration failed.
export const dynamic = 'force-dynamic';
export const revalidate = 0;
export const fetchCache = 'force-no-store';

export default function CasesPage() {
  return <CasesView />;
}
