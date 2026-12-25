/** Start the attack lab: `npm run lab`. */
import { createLabServer } from './lab-server.ts';

const port = Number(process.env.PORT ?? 3001);

// Always local: this server attacks its own users.
createLabServer('dist').http.listen(port, '127.0.0.1', () => {
  console.log(`Attack lab running at http://localhost:${port}`);
});
