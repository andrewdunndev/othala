// No page uses astro:assets, and the stock /_image endpoint loads sharp for any unauthenticated request. Answer 404 instead.
export const GET = () => new Response(null, { status: 404 });
