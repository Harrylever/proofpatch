export interface IUsersService {
  byId(id: string): any;
  byEmail(email: string): any;
  byName(name: string): any;
  deep(name: string): any;
}
