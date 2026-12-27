export interface ClientOptions {
  endpoint: string;
}

export interface Client {
  connect(): Promise<void>;
}

export declare const SDK_VERSION: string;
export declare function createClient(options: ClientOptions): Client;
export { helperA, helperB as renamedB } from './utils';
