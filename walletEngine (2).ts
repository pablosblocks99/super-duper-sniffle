import * as bip39 from 'bip39';
import { ethers } from 'ethers';

export interface DerivedWallet {
  chain: string;
  address: string;
  privateKey: string;
  publicKey: string;
  path: string;
}

export interface WalletData {
  mnemonic: string;
  wallets: DerivedWallet[];
  createdAt: number;
}

/**
 * Client-side HD Wallet Engine
 * All derivation happens in the browser - private keys never leave the client
 */
export class WalletEngine {
  /**
   * Generate a new BIP39 mnemonic phrase
   */
  static generateMnemonic(wordCount: 12 | 24 = 12): string {
    const strength = wordCount === 12 ? 128 : 256;
    return bip39.generateMnemonic(strength);
  }

  /**
   * Validate a mnemonic phrase
   */
  static isValidMnemonic(mnemonic: string): boolean {
    return bip39.validateMnemonic(mnemonic);
  }

  /**
   * Derive multi-chain wallets from a mnemonic
   * Supports: EVM (Ethereum, BSC, Polygon), Bitcoin, Tron, Solana
   */
  static deriveWallets(mnemonic: string, passphrase: string = ''): DerivedWallet[] {
    if (!this.isValidMnemonic(mnemonic)) {
      throw new Error('Invalid mnemonic phrase');
    }

    const seed = bip39.mnemonicToSeedSync(mnemonic, passphrase);
    const wallets: DerivedWallet[] = [];

    // EVM chains (Ethereum, BSC, Polygon, etc.)
    const evmPath = "m/44'/60'/0'/0/0";
    const evmWallet = ethers.HDNodeWallet.fromSeed(seed).derivePath(evmPath);
    wallets.push({
      chain: 'EVM',
      address: evmWallet.address,
      privateKey: evmWallet.privateKey,
      publicKey: evmWallet.publicKey,
      path: evmPath,
    });

    // Bitcoin (BIP84 SegWit)
    const btcPath = "m/84'/0'/0'/0/0";
    const btcWallet = ethers.HDNodeWallet.fromSeed(seed).derivePath(btcPath);
    wallets.push({
      chain: 'BTC',
      address: btcWallet.address,
      privateKey: btcWallet.privateKey,
      publicKey: btcWallet.publicKey,
      path: btcPath,
    });

    // Tron
    const tronPath = "m/44'/195'/0'/0/0";
    const tronWallet = ethers.HDNodeWallet.fromSeed(seed).derivePath(tronPath);
    wallets.push({
      chain: 'TRX',
      address: tronWallet.address,
      privateKey: tronWallet.privateKey,
      publicKey: tronWallet.publicKey,
      path: tronPath,
    });

    // Solana
    const solanaPath = "m/44'/501'/0'/0'";
    const solanaWallet = ethers.HDNodeWallet.fromSeed(seed).derivePath(solanaPath);
    wallets.push({
      chain: 'SOL',
      address: solanaWallet.address,
      privateKey: solanaWallet.privateKey,
      publicKey: solanaWallet.publicKey,
      path: solanaPath,
    });

    return wallets;
  }

  /**
   * Get EVM provider for a specific chain
   */
  static getEVMProvider(chainId: number): ethers.JsonRpcProvider {
    const rpcUrls: Record<number, string> = {
      1: 'https://cloudflare-eth.com', // Ethereum
      56: 'https://bsc-dataseed.binance.org', // BSC
      137: 'https://polygon-rpc.com', // Polygon
      250: 'https://rpc.ftm.tools', // Fantom
      43114: 'https://api.avax.network/ext/bc/C/rpc', // Avalanche
    };

    const rpcUrl = rpcUrls[chainId] || rpcUrls[1];
    return new ethers.JsonRpcProvider(rpcUrl);
  }

  /**
   * Sign a transaction with a private key
   */
  static async signTransaction(
    privateKey: string,
    to: string,
    amount: string,
    chainId: number = 1
  ): Promise<string> {
    const provider = this.getEVMProvider(chainId);
    const wallet = new ethers.Wallet(privateKey, provider);

    const tx = {
      to,
      value: ethers.parseEther(amount),
      gasLimit: 21000,
      gasPrice: (await provider.getFeeData()).gasPrice,
    };

    const signedTx = await wallet.signTransaction(tx);
    return signedTx;
  }

  /**
   * Broadcast a signed transaction
   */
  static async broadcastTransaction(
    signedTx: string,
    chainId: number = 1
  ): Promise<string> {
    const provider = this.getEVMProvider(chainId);
    const tx = await provider.broadcastTransaction(signedTx);
    return tx.hash;
  }
}
