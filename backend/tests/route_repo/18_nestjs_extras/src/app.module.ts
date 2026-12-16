import { Module } from '@nestjs/common';
import { ItemsModule } from './items.module';

@Module({ imports: [ItemsModule] })
export class AppModule {}
