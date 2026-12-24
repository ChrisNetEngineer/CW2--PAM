CREATE TABLE session_input_events (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  session_id UUID NOT NULL REFERENCES sessions (id),
  occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  input_text TEXT NOT NULL,
  CONSTRAINT session_input_events_text_check CHECK (char_length(input_text) BETWEEN 1 AND 4096)
);

CREATE INDEX session_input_events_session_occurred_idx
  ON session_input_events (session_id, occurred_at);
