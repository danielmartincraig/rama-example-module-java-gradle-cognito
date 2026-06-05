package com.example.serialization;


import java.util.HashMap;
import java.util.Map;

import com.example.data.AddContact;
import com.example.data.Contact;
import com.example.data.ContactQueryResult;
import com.example.data.ContactQueryResults;
import com.example.data.ContactResult;
import com.example.data.ContactResultContent;

public class ApiSerialization extends ThriftSerialization {
  @Override
  protected Map<Integer, Class> typeIds() {
    Map<Integer, Class> ret = new HashMap<>();
    Class[] classes = {
            AddContact.class,
            Contact.class,
            ContactQueryResult.class,
            ContactQueryResults.class,
            ContactResult.class,
            ContactResultContent.class
    };
    for (int i = 0; i < classes.length; i++) ret.put(i, classes[i]);
    return ret;
  }
}
