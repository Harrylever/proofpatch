import * as common from '@nestjs/common';
import { db } from '../db';

@common.Controller({ path: 'admin' })
export class AdminController {
  @common.UseGuards()
  @common.Patch(['a', 'b'])
  update(@common.Body('role') role: string) {
    return db.query("UPDATE admins SET role = '" + role + "'");
  }
}
