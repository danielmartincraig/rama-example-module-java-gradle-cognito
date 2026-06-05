package com.example.api;

import java.util.List;

import com.example.api.pojos.GetContact;
import com.example.data.ContactQueryResult;
import java.util.ArrayList;

public class ApiHelpers {
    public static List<GetContact> createGetContacts(ContactQueryResult contactQueryResult) {
        List<GetContact> getContacts = new ArrayList<>();
        getContacts.add(new GetContact(contactQueryResult.result));
        return getContacts;
    }
}
