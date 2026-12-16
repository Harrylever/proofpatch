import { Controller, Get } from '@nestjs/common';

@Controller()
class HealthController {
  @Get('healthz')
  check() {
    return 'ok';
  }
}

export { HealthController };
