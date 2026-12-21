export async function GET(event) { return new Response('pong'); }
export const POST = async ({ request }) => new Response('ok');
