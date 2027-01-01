import { createClient } from '@supabase/supabase-js'

const db = createClient(import.meta.env.VITE_URL, import.meta.env.VITE_ANON)

// Private notes of the person who is logged in.
export const myNotes = () => db.from('notes').select('id, body')
