import { useEffect, useState } from 'react';
import { subscribe } from './api';

export default function LogPanel() {
  const [entries, setEntries] = useState([]);
  useEffect(() => subscribe(setEntries), []);
  return (
    <div>
      <h3>HTTP-обмін</h3>
      {entries.map((e) => (
        <details key={e.id} style={{ marginBottom: 6 }}>
          <summary>
            #{e.id} {e.time} {e.request.method} {e.request.url} →{' '}
            <b>{e.response?.status}</b> ({e.response?.durationMs} мс)
          </summary>
          {e.plainText && <p>Початковий текст: {e.plainText}</p>}
          <pre>{JSON.stringify(e.request, null, 2)}</pre>
          <pre>{JSON.stringify(e.response, null, 2)}</pre>
          {e.decryptedAnswer && <p>Розшифрована відповідь: {e.decryptedAnswer}</p>}
        </details>
      ))}
    </div>
  );
}