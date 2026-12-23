/**
 * W3C Bitstring Status List Client (#267)
 *
 * TypeScript SDK client for interacting with the BitstringStatusList
 * Soroban contract. Provides methods for creating status lists,
 * updating revocation entries, and checking credential status.
 */

import {
  SorobanRpc,
  TransactionBuilder,
  Networks,
  Contract,
  Address,
  Keypair,
  nativeToScVal,
  scValToNative,
  xdr,
} from 'stellar-sdk';
import { StellarIdentityConfig } from './types';
import { StellarIdentityError, ErrorCode } from './errors';
import { Logger } from './logger';

const encoder = new TextEncoder();

function encodeStr(value: string): Uint8Array {
  return encoder.encode(value);
}

/**
 * Build the `ScVal` argument list for `create_status_list`.
 * Exported so contract-boundary tests can validate the encoded types
 * against the contract's declared parameters.
 */
export function encodeCreateStatusListArgs(
  admin: string,
  listId: string,
  size: number,
): import('stellar-sdk').xdr.ScVal[] {
  return [
    new Address(admin).toScVal(),
    nativeToScVal(encodeStr(listId), { type: 'bytes' }),
    nativeToScVal(size, { type: 'u32' }),
  ];
}

/**
 * Build the `ScVal` argument list for `update_status_list_entry`.
 */
export function encodeUpdateStatusListEntryArgs(
  admin: string,
  listId: string,
  index: number,
  revoked: boolean,
): import('stellar-sdk').xdr.ScVal[] {
  return [
    new Address(admin).toScVal(),
    nativeToScVal(encodeStr(listId), { type: 'bytes' }),
    nativeToScVal(index, { type: 'u32' }),
    nativeToScVal(revoked, { type: 'bool' }),
  ];
}

/**
 * Build the `ScVal` argument list for `check_status_list_entry`.
 */
export function encodeCheckStatusListArgs(
  listId: string,
  index: number,
): import('stellar-sdk').xdr.ScVal[] {
  return [
    nativeToScVal(encodeStr(listId), { type: 'bytes' }),
    nativeToScVal(index, { type: 'u32' }),
  ];
}

/**
 * Build the `ScVal` argument list for `expand_status_list`.
 */
export function encodeExpandStatusListArgs(
  admin: string,
  listId: string,
  minSize: number,
): import('stellar-sdk').xdr.ScVal[] {
  return [
    new Address(admin).toScVal(),
    nativeToScVal(encodeStr(listId), { type: 'bytes' }),
    nativeToScVal(minSize, { type: 'u32' }),
  ];
}

/**
 * Build the `ScVal` argument list for `get_metadata`.
 */
export function encodeGetMetadataArgs(
  listId: string,
): import('stellar-sdk').xdr.ScVal[] {
  return [nativeToScVal(encodeStr(listId), { type: 'bytes' })];
}

export interface StatusListMetadata {
  id: string;
  issuer: string;
  size: number;
  revokedCount: number;
  createdAt: number;
  lastUpdated: number;
  active: boolean;
}

export class StatusListClient {
  private rpc: SorobanRpc.Server;
  private config: StellarIdentityConfig;
  private contract: Contract;
  private logger: Logger;
  private networkPassphrase: string;

  constructor(config: StellarIdentityConfig, contractAddress: string) {
    this.config = config;
    this.rpc = new SorobanRpc.Server(config.rpcUrl ?? (config.network === 'mainnet'
      ? 'https://soroban-rpc.stellar.org'
      : config.network === 'futurenet'
        ? 'https://rpc-futurenet.stellar.org'
        : 'https://soroban-testnet.stellar.org'));
    this.contract = new Contract(contractAddress);
    this.logger = Logger.get('status-list');
    this.networkPassphrase = config.networkPassphrase ?? Networks.TESTNET;
  }

  /**
   * Create a new status list with the given number of entries.
   */
  async createStatusList(
    admin: Keypair,
    listId: string,
    size: number,
  ): Promise<void> {
    this.logger.info(`Creating status list: ${listId} with size ${size}`);

    const args = [
      new Address(admin.publicKey()).toScVal(),
      nativeToScVal(encodeStr(listId)),
      nativeToScVal(size, { type: 'u32' }),
    ];

    await this.invoke(admin, 'create_status_list', args, 'Failed to create status list');
  }

  /**
   * Update the revocation status of a credential at a given index.
   */
  async updateStatusListEntry(
    admin: Keypair,
    listId: string,
    index: number,
    revoked: boolean,
  ): Promise<void> {
    this.logger.info(`Updating status list entry: ${listId}[${index}] = ${revoked}`);

    const args = [
      new Address(admin.publicKey()).toScVal(),
      nativeToScVal(encodeStr(listId)),
      nativeToScVal(index, { type: 'u32' }),
      nativeToScVal(revoked),
    ];

    await this.invoke(admin, 'update_status_list_entry', args, 'Failed to update status list entry');
  }

  /**
   * Check whether a credential at a given index has been revoked.
   */
  async checkStatusList(
    listId: string,
    index: number,
  ): Promise<boolean> {
    this.logger.debug(`Checking status list: ${listId}[${index}]`);

    const args = encodeCheckStatusListArgs(listId, index);

    const retval = await this.simulateRead('check_status_list_entry', args);
    return Boolean(scValToNative(retval));
  }

  /**
   * Dynamically expand a status list to accommodate more entries.
   */
  async expandStatusList(
    admin: Keypair,
    listId: string,
    minSize: number,
  ): Promise<number> {
    this.logger.info(`Expanding status list: ${listId} to at least ${minSize}`);

    const args = [
      new Address(admin.publicKey()).toScVal(),
      nativeToScVal(encodeStr(listId)),
      nativeToScVal(minSize, { type: 'u32' }),
    ];

    await this.invoke(admin, 'expand_status_list', args, 'Failed to expand status list');
    const meta = await this.getMetadata(listId);
    return meta.size;
  }

  /**
   * Get metadata for a status list.
   */
  async getMetadata(listId: string): Promise<StatusListMetadata> {
    const args = [nativeToScVal(encodeStr(listId))];
    const retval = await this.simulateRead('get_metadata', args);
    const native = scValToNative(retval) as Record<string, unknown>;
    return {
      id: String(native.id ?? ''),
      issuer: String(native.issuer ?? ''),
      size: Number(native.size ?? 0),
      revokedCount: Number(native.revoked_count ?? 0),
      createdAt: Number(native.created_at ?? 0),
      lastUpdated: Number(native.last_updated ?? 0),
      active: Boolean(native.active ?? false),
    };
  }

  private async invoke(
    admin: Keypair,
    method: string,
    args: xdr.ScVal[],
    errorPrefix: string,
  ): Promise<void> {
    const account = await this.rpc.getAccount(admin.publicKey());
    const tx = new TransactionBuilder(account, {
      fee: '100',
      networkPassphrase: this.networkPassphrase,
    })
      .addOperation(this.contract.call(method, ...args))
      .setTimeout(30)
      .build();

    const prepared = await this.rpc.prepareTransaction(tx);
    prepared.sign(admin);
    const result = await this.rpc.sendTransaction(prepared);
    if (result.status === 'ERROR') {
      throw new StellarIdentityError(
        ErrorCode.CONTRACT_ERROR,
        `${errorPrefix}: ${JSON.stringify(result.errorResult)}`,
      );
    }
  }

  private async simulateRead(method: string, args: xdr.ScVal[]): Promise<xdr.ScVal> {
    const source = this.config.keypair?.publicKey();
    if (!source) {
      throw new StellarIdentityError(
        ErrorCode.ConfigMissingKeypair,
        'keypair is required for status list read operations',
      );
    }

    const account = await this.rpc.getAccount(source);
    const tx = new TransactionBuilder(account, {
      fee: '100',
      networkPassphrase: this.networkPassphrase,
    })
      .addOperation(this.contract.call(method, ...args))
      .setTimeout(30)
      .build();

    const sim = await this.rpc.simulateTransaction(tx);
    if (SorobanRpc.Api.isSimulationError(sim)) {
      throw new StellarIdentityError(
        ErrorCode.CONTRACT_ERROR,
        (sim as SorobanRpc.Api.SimulateTransactionErrorResponse).error,
      );
    }

    const retval = (sim as SorobanRpc.Api.SimulateTransactionSuccessResponse).result?.retval;
    if (!retval) {
      throw new StellarIdentityError(
        ErrorCode.CONTRACT_ERROR,
        `No return value from contract method '${method}'`,
      );
    }
    return retval;
  }
}
