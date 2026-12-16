// Decorators named like Nest's but not imported from @nestjs/common: not routes.
import { Get } from './my-decorators';

function Controller(_p?: string) { return (t: any) => t; }

@Controller('decoy')
export class NotNest {
  @Get('nope')
  x() { return 1; }
}
