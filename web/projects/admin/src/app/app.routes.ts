import { Routes } from '@angular/router';

export const routes: Routes = [
  {
    path: '',
    title: 'Dashboard',
    loadComponent: () => import('./dashboard/dashboard').then((m) => m.Dashboard),
  },
  {
    path: 'federation',
    title: 'Federation',
    loadComponent: () => import('./federation/federation').then((m) => m.Federation),
  },
  {
    path: 'rooms',
    title: 'Group chat',
    loadComponent: () => import('./rooms/rooms').then((m) => m.RoomsPage),
  },
  {
    path: 'rooms/:jid',
    title: 'Room',
    loadComponent: () => import('./rooms/room-detail').then((m) => m.RoomDetail),
  },
  {
    path: 'sessions',
    title: 'Sessions',
    loadComponent: () => import('./moderation/sessions').then((m) => m.SessionsPage),
  },
  {
    path: 'moderation',
    title: 'Moderation',
    loadComponent: () => import('./moderation/moderation').then((m) => m.ModerationPage),
  },
  {
    path: 'directory',
    title: 'Directory',
    loadComponent: () => import('./directory/directory').then((m) => m.DirectoryPage),
  },
  {
    path: 'config',
    title: 'Settings',
    loadComponent: () => import('./config/config-editor').then((m) => m.ConfigEditor),
    canDeactivate: [(c: { canLeave(): boolean }) => c.canLeave()],
  },
  {
    path: 'config/versions',
    title: 'Configuration history',
    loadComponent: () => import('./config/versions').then((m) => m.Versions),
  },
  {
    path: 'config/versions/:id',
    title: 'Configuration version',
    loadComponent: () => import('./config/version-detail').then((m) => m.VersionDetailPage),
  },
  {
    path: 'audit',
    title: 'Audit log',
    loadComponent: () => import('./audit/audit').then((m) => m.Audit),
  },
  {
    path: 'signed-out',
    title: 'Signed out',
    loadComponent: () => import('./signed-out').then((m) => m.SignedOut),
  },
  {
    path: '**',
    title: 'Not found',
    loadComponent: () => import('./not-found').then((m) => m.NotFound),
  },
];
