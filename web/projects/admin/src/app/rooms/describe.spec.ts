import { describe, expect, it } from 'vitest';
import { RoomConfig } from '../api';
import { accessTags, isNever, roomLabel, rulesOf } from './describe';

const cfg: RoomConfig = {
  name: '',
  description: '',
  public: true,
  persistent: true,
  members_only: false,
  moderated: false,
  whois: 'moderators',
  max_occupants: 500,
  allow_invites: false,
  change_subject: false,
  allow_pm: 'anyone',
  history_length: 20,
};

describe('roomLabel', () => {
  it('prefers the name, else the local part', () => {
    expect(roomLabel({ jid: 'lounge@conference.example.com', name: 'The Lounge' })).toBe(
      'The Lounge',
    );
    expect(roomLabel({ jid: 'lounge@conference.example.com', config: { name: '' } })).toBe(
      'lounge',
    );
  });
});

describe('accessTags', () => {
  it('lists access facts', () => {
    expect(
      accessTags({ public: false, persistent: false, members_only: true, has_password: true }),
    ).toEqual(['Hidden', 'Temporary', 'Members only', 'Password']);
  });
});

describe('rulesOf', () => {
  it('describes defaults', () => {
    const r = rulesOf(cfg);
    expect(r).toContain('Only moderators see real addresses.');
    expect(r).toContain('New occupants see the last 20 messages.');
    expect(r.some((x) => x.includes('invite'))).toBe(false);
  });
  it('mentions invites only for members-only rooms', () => {
    expect(rulesOf({ ...cfg, members_only: true, allow_invites: true })).toContain(
      'Occupants may invite people, which makes them members.',
    );
  });
});

describe('isNever', () => {
  it('treats Go zero times as never', () => {
    expect(isNever('0001-01-01T00:00:00Z')).toBe(true);
    expect(isNever('2026-12-04T00:00:00Z')).toBe(false);
  });
});
