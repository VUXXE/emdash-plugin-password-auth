import { definePlugin } from 'emdash';
import { PASSWORD_PLUGIN_ID, PASSWORD_PLUGIN_VERSION } from './index';

/** Runtime factory invoked by EmDash's virtual plugins loader. */
export function createPlugin() {
  return definePlugin({
    id: PASSWORD_PLUGIN_ID,
    version: PASSWORD_PLUGIN_VERSION,
    admin: {
      entry: 'emdash-plugin-password-auth/plugin-admin',
      pages: [{ path: '/', label: 'Password', icon: 'key' }],
    },
  });
}

export default createPlugin;
