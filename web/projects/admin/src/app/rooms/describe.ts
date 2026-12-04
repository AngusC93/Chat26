import { RoomConfig, RoomSummary } from '../api';

/** The local part of a room JID, for headings when the room has no name. */
export function roomLabel(r: { jid: string; name?: string; config?: { name: string } }): string {
  const name = r.name ?? r.config?.name ?? '';
  return name || r.jid.split('@')[0];
}

/** Short access facts: "Public · Persistent · Password". */
export function accessTags(
  r: Pick<RoomSummary, 'public' | 'persistent' | 'members_only' | 'has_password'>,
): string[] {
  const tags = [r.public ? 'Public' : 'Hidden', r.persistent ? 'Persistent' : 'Temporary'];
  if (r.members_only) tags.push('Members only');
  if (r.has_password) tags.push('Password');
  return tags;
}

/** The room's rules in sentences, for the detail page. */
export function rulesOf(c: RoomConfig): string[] {
  const out: string[] = [];
  out.push(
    c.whois === 'anyone'
      ? 'Everyone in the room sees real addresses.'
      : 'Only moderators see real addresses.',
  );
  if (c.moderated) out.push('Only occupants with voice may speak.');
  const pm = {
    anyone: 'Anyone',
    participants: 'Participants',
    moderators: 'Only moderators',
    none: 'No one',
  }[c.allow_pm];
  out.push(`${pm} may send private messages.`);
  out.push(
    c.change_subject ? 'Anyone may change the subject.' : 'Only moderators may change the subject.',
  );
  if (c.members_only)
    out.push(
      c.allow_invites
        ? 'Occupants may invite people, which makes them members.'
        : 'Only admins may invite people.',
    );
  out.push(
    c.history_length
      ? `New occupants see the last ${c.history_length} messages.`
      : 'New occupants see no history.',
  );
  out.push(c.max_occupants ? `At most ${c.max_occupants} occupants.` : 'No occupant limit.');
  return out;
}

/** A zero Go time ("0001-01-01…") means never. */
export function isNever(iso: string | undefined): boolean {
  return !iso || iso.startsWith('0001-');
}
