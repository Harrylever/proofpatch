export async function loader({ request }) { return new Response('pong'); }
export async function action({ request }) { return new Response('ok'); }
