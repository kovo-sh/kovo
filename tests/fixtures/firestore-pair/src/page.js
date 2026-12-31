// Teamlist: the tasks of one's organization, live. Everything goes through Firebase's own library, as its documents show it.
import { initializeApp } from 'firebase/app'
import { getAuth, onAuthStateChanged, signInWithEmailAndPassword, signOut } from 'firebase/auth'
import {
  addDoc,
  collection,
  doc,
  getDoc,
  getDocs,
  getFirestore,
  onSnapshot,
  serverTimestamp,
  setDoc,
  updateDoc,
} from 'firebase/firestore'

const { firebase } = await (await fetch('/config.json')).json()
const app = initializeApp(firebase)
const auth = getAuth(app)
const db = getFirestore(app)
const $ = id => document.getElementById(id)
const showError = error => ($('error').textContent = error ? (error.code ?? error.message) : '')
const listOf = texts =>
  texts.map(text => Object.assign(document.createElement('li'), { textContent: text }))

let org = null
let stop = () => {}

function showTasks({ docs }) {
  $('tasks').replaceChildren(
    ...docs.map(one => {
      const { title, done } = one.data()
      const [item] = listOf([`${title}${done ? ' done' : ''} `])
      const button = Object.assign(document.createElement('button'), { textContent: 'finish' })
      button.onclick = () => updateDoc(one.ref, { done: true }).then(() => showError(), showError)
      item.append(button)
      return item
    }),
  )
}

onAuthStateChanged(auth, async user => {
  stop()
  $('login').hidden = user !== null
  $('home').hidden = user === null
  if (user === null) return
  try {
    // Whoever signs in is written down in their own profile.
    const profile = doc(db, 'users', user.uid)
    await setDoc(profile, { lastSeen: serverTimestamp() }, { merge: true })
    org = (await getDoc(profile)).data().org
    const { role } = (await getDoc(doc(db, 'orgs', org, 'members', user.uid))).data()
    $('who').textContent = `${user.email} ${role} of ${org}`
    if (role === 'admin')
      $('plan').textContent = (await getDoc(doc(db, 'orgs', org, 'plans', 'current'))).data().price
    stop = onSnapshot(collection(db, 'orgs', org, 'tasks'), showTasks, showError)
  } catch (error) {
    showError(error)
  }
})

$('login').onsubmit = event => {
  event.preventDefault()
  signInWithEmailAndPassword(auth, $('email').value, $('password').value).then(
    () => showError(),
    showError,
  )
}
$('add').onsubmit = event => {
  event.preventDefault()
  addDoc(collection(db, 'orgs', org, 'tasks'), { title: $('title').value, done: false }).then(
    () => showError(),
    showError,
  )
  $('title').value = ''
}
$('leave').onclick = () => signOut(auth)

// The notices are for whoever opens the page.
getDocs(collection(db, 'notices')).then(
  ({ docs }) => $('notices').replaceChildren(...listOf(docs.map(one => one.data().text))),
  showError,
)
