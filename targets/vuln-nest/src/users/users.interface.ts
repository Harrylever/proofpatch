export interface IUsersService {
  login(username: string, password: string): any[];
  byId(id: string): any;
}
