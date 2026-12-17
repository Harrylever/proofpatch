import { Controller, Get } from '@nestjs/common';
import { RouteKey } from './enum';

@Controller(RouteKey.Assets)
export class AssetsController {
  @Get(RouteKey.ById)
  find() {
    return 1;
  }
}
