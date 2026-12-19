export type Kind = 'note' | 'link' | 'quote' | 'photo' | 'reminder';

export interface Entry {
  id: string;
  kind: Kind;
  title: string;
  body: string;
  url: string;
  attribution: string;
  tags: string[];
  pinned: boolean;
  archived: boolean;
  created_ms: number;
  modified_ms: number;
  description: string;
  due_ms: number | null;
  done: boolean;
  repeat_rule: string;
  blob_id: string;
  thumb_id: string;
  snapshot_id: string;
}

export type Patch = Partial<Pick<Entry, 'title' | 'body' | 'url' | 'attribution' | 'tags' | 'pinned' | 'archived' | 'description' | 'done' | 'repeat_rule' | 'blob_id' | 'thumb_id' | 'snapshot_id'>> & { due_ms?: number };

export interface DeviceRow { id: string; name: string; lastSeen: number; mine: boolean }
export type Filter = 'all' | 'note' | 'link' | 'quote' | 'photo' | 'reminder' | 'pinned' | 'archive' | { tag: string };
