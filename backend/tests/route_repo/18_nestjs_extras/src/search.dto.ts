import { IsUUID } from 'class-validator';

export class SearchDto {
  @IsUUID()
  id: string;
}
