import { useEffect, useState } from 'react';
import { Navigate, Route, Routes } from 'react-router-dom';
import { loadSessions, sendMessage } from './chat';
import { keycloak } from './keycloak';
import LogPanel from './LogPanel.jsx';

const HOME = window.location.origin + '/';

function Home() {
  if (keycloak.authenticated) return <Navigate to="/app" replace />;
  return (
    <div style={{ padding: 24 }}>
      <h1>OIDC Lab</h1>
      <p>Ви гість.</p>
      <button onClick={() => keycloak.register({ redirectUri: HOME })}>Зареєструватися</button>{' '}
      <button onClick={() => keycloak.login({ redirectUri: HOME })}>Увійти</button>
    </div>
  );
}

function Protected({ children }) {
  useEffect(() => {
    if (!keycloak.authenticated) keycloak.login({ redirectUri: HOME });
  }, []);
  return keycloak.authenticated ? children : <p>Перехід до входу...</p>;
}

function Dashboard() {
  const [text, setText] = useState('');
  const [result, setResult] = useState(null);
  const [sessions, setSessions] = useState(null);
  const [error, setError] = useState('');
  const name = keycloak.idTokenParsed?.name || keycloak.idTokenParsed?.preferred_username;

  const run = async (fn) => {
    setError('');
    try { await fn(); } catch (e) { setError(e.message); }
  };

  return (
    <div style={{ padding: 24 }}>
      <p>
        Користувач: <b>{name}</b>{' '}
        <button onClick={() => keycloak.logout({ redirectUri: HOME })}>Вийти</button>
      </p>

      <input value={text} onChange={(e) => setText(e.target.value)} placeholder="Повідомлення" />{' '}
      <button disabled={!text} onClick={() => run(async () => setResult(await sendMessage(text)))}>
        Надіслати
      </button>
      {result && <p>Відповідь: <b>{result.answer}</b> (сесія {result.sessionId})</p>}

      <p>
        <button onClick={() => run(async () => setSessions(await loadSessions()))}>
          Показати сесії
        </button>
      </p>
      {sessions && <pre>{JSON.stringify(sessions, null, 2)}</pre>}
      {error && <p style={{ color: 'crimson' }}>{error}</p>}

      <LogPanel />
    </div>
  );
}

export default function App() {
  return (
    <Routes>
      <Route path="/" element={<Home />} />
      <Route path="/app" element={<Protected><Dashboard /></Protected>} />
    </Routes>
  );
}