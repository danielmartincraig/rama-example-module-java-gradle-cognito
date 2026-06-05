namespace java com.example.data

struct Contact {
  1: required string contactName;
  2: required string phoneNumber;
}

struct ContactResultContent {
  1: required Contact contact;
}

struct ContactResult {
  1: required ContactResultContent content;
}

struct ContactQueryResult {
  1: required ContactResult result;
}

struct ContactQueryResults {
  1: required list<ContactQueryResult> results;
  2: required bool reachedEnd;
  3: required bool refreshed;
}

struct AddContact {
  1: required Contact contact;
}

