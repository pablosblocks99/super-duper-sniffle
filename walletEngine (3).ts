import { describe, it, expect } from 'vitest';
import { WalletEngine } from './walletEngine';

// Note: These tests run in jsdom environment
// Full wallet derivation tests are performed in browser integration tests
// This suite focuses on validation and error handling
describe('WalletEngine', () => {
  describe('generateMnemonic', () => {
    it('should generate a valid 12-word mnemonic', () => {
      const mnemonic = WalletEngine.generateMnemonic(12);
      const words = mnemonic.split(' ');
      expect(words).toHaveLength(12);
      expect(WalletEngine.isValidMnemonic(mnemonic)).toBe(true);
    });

    it('should generate a valid 24-word mnemonic', () => {
      const mnemonic = WalletEngine.generateMnemonic(24);
      const words = mnemonic.split(' ');
      expect(words).toHaveLength(24);
      expect(WalletEngine.isValidMnemonic(mnemonic)).toBe(true);
    });

    it('should generate different mnemonics on each call', () => {
      const mnemonic1 = WalletEngine.generateMnemonic();
      const mnemonic2 = WalletEngine.generateMnemonic();
      expect(mnemonic1).not.toBe(mnemonic2);
    });
  });

  describe('isValidMnemonic', () => {
    it('should validate a correct mnemonic', () => {
      const mnemonic = WalletEngine.generateMnemonic();
      expect(WalletEngine.isValidMnemonic(mnemonic)).toBe(true);
    });

    it('should reject an invalid mnemonic', () => {
      expect(WalletEngine.isValidMnemonic('invalid mnemonic phrase')).toBe(false);
    });

    it('should reject empty string', () => {
      expect(WalletEngine.isValidMnemonic('')).toBe(false);
    });
  });

  describe('deriveWallets', () => {
    it('should throw error for invalid mnemonic', () => {
      expect(() => {
        WalletEngine.deriveWallets('invalid mnemonic phrase');
      }).toThrow('Invalid mnemonic phrase');
    });

    it('should throw error for empty mnemonic', () => {
      expect(() => {
        WalletEngine.deriveWallets('');
      }).toThrow('Invalid mnemonic phrase');
    });
  });

  // Integration tests for wallet derivation are run separately
  // These unit tests focus on mnemonic validation and error handling
});
