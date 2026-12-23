/**
 * CleanImage Encrypted Message Queue (Kafka/RabbitMQ-Compatible Zero-Dep Secure Broker)
 * Signs every message with ML-DSA-65 and encrypts payloads with AES-256-GCM before enqueueing.
 */
import { aes256Gcm } from '../cryptographic/symmetric/aes_gcm.ts';
import { mlDsa65 } from '../pqc/signatures/mldsa.ts';
import type { AEADSealedPayload } from '../cryptographic/interfaces.ts';
import { randomBytes, randomUUID } from '../utils/secureRandom.ts';
import { CleanImageError } from '../core/errors.ts';

export interface SecureQueueEnvelope {
  readonly messageId: string;
  readonly topic: string;
  readonly sealed: AEADSealedPayload;
  readonly pqcSignature: Uint8Array;
  readonly enqueuedAt: number;
}

export class SecureMessageQueue {
  private readonly queues = new Map<string, SecureQueueEnvelope[]>();
  private readonly encKey = randomBytes(32);
  private readonly signKeys = mlDsa65.generateKeyPair();

  public publish(topic: string, payload: unknown): SecureQueueEnvelope {
    const messageId = `mq_${randomUUID().slice(0, 12)}`;
    const raw = new TextEncoder().encode(JSON.stringify(payload));
    const sealed = aes256Gcm.encrypt(raw, this.encKey, new TextEncoder().encode(`${topic}:${messageId}`));
    const pqcSignature = mlDsa65.sign(sealed.ciphertext, this.signKeys.secretKey);
    const envelope: SecureQueueEnvelope = {
      messageId,
      topic,
      sealed,
      pqcSignature,
      enqueuedAt: Date.now(),
    };
    const list = this.queues.get(topic) ?? [];
    list.push(envelope);
    this.queues.set(topic, list);
    return envelope;
  }

  public consume<T = unknown>(topic: string): T | null {
    const list = this.queues.get(topic);
    if (!list || list.length === 0) return null;
    const envelope = list.shift()!;
    if (!mlDsa65.verify(envelope.sealed.ciphertext, envelope.pqcSignature, this.signKeys.publicKey)) {
      throw new CleanImageError('MQ_SIGNATURE_INVALID', `ML-DSA verification failed for message ${envelope.messageId}.`, 'critical');
    }
    const plain = aes256Gcm.decrypt(envelope.sealed, this.encKey);
    return JSON.parse(new TextDecoder().decode(plain)) as T;
  }

  public depth(topic: string): number {
    return this.queues.get(topic)?.length ?? 0;
  }
}

export const secureMessageQueue = new SecureMessageQueue();
