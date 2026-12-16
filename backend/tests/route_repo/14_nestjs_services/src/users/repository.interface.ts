export interface IUsersRepository {
  findById(id: string): any;
  findByEmail(email: string): any;
  byName(name: string): any;
  deep(name: string): any;
}
