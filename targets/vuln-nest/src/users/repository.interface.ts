export interface IUsersRepository {
  findByCredentials(username: string, password: string): any[];
  findById(id: string): any;
}
